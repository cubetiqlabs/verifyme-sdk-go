package verifyme

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// VerifyWebhookInput configures VerifyWebhook and ParseWebhook.
type VerifyWebhookInput struct {
	// Payload is the exact raw HTTP request body bytes received from Verifyme.
	Payload []byte

	// Signature is the raw X-Verifyme-Signature header value ("t=<unix>,v1=<hex>").
	Signature string

	// Secret is the webhook signing secret (e.g. "whsec_...").
	Secret string

	// Tolerance is the maximum allowed clock skew / replay window.
	// Defaults to DefaultWebhookTolerance (300s) when zero.
	// Set a negative value (e.g. -1) to disable timestamp tolerance checking.
	Tolerance time.Duration

	// Now optionally overrides time.Now() for deterministic testing.
	Now time.Time
}

// SignWebhook computes an X-Verifyme-Signature header value ("t=<unix>,v1=<hex>")
// using HMAC-SHA256 over "<unix>.<payload>".
func SignWebhook(secret string, at time.Time, payload []byte) string {
	ts := at.Unix()
	mac := computeWebhookMAC(secret, ts, payload)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac))
}

// VerifyWebhook validates an X-Verifyme-Signature header against raw payload bytes
// using constant-time HMAC-SHA256 comparison and replay-window enforcement.
// It never panics and returns false on any malformed, missing, expired, or mismatched input.
func VerifyWebhook(input VerifyWebhookInput) bool {
	if input.Secret == "" || input.Signature == "" {
		return false
	}

	ts, v1Signatures, ok := parseSignatureHeader(input.Signature)
	if !ok || len(v1Signatures) == 0 {
		return false
	}

	tolerance := input.Tolerance
	if tolerance == 0 {
		tolerance = DefaultWebhookTolerance
	}
	if tolerance > 0 {
		now := input.Now
		if now.IsZero() {
			now = time.Now()
		}
		diff := now.Unix() - ts
		if diff < 0 {
			diff = -diff
		}
		if float64(diff) > tolerance.Seconds() {
			return false
		}
	}

	expectedMAC := computeWebhookMAC(input.Secret, ts, input.Payload)
	for _, sigHex := range v1Signatures {
		// SHA-256 hex digest must be exactly 64 hex chars (32 bytes).
		if len(sigHex) != sha256.Size*2 {
			continue
		}
		actualMAC, err := hex.DecodeString(sigHex)
		if err != nil || len(actualMAC) != sha256.Size {
			continue
		}
		if hmac.Equal(expectedMAC, actualMAC) {
			return true
		}
	}
	return false
}

// ParseWebhook verifies the webhook signature and unmarshals the raw JSON payload into T.
// Returns *Error wrapping ErrInvalidSignature if verification fails, or ErrInvalidPayload if JSON is invalid.
func ParseWebhook[T any](input VerifyWebhookInput) (*T, error) {
	if !VerifyWebhook(input) {
		return nil, newClientError("webhook signature is invalid or expired", ErrInvalidSignature)
	}
	var out T
	if err := json.Unmarshal(input.Payload, &out); err != nil {
		return nil, newClientError(fmt.Sprintf("decode webhook payload: %v", err), errors.Join(ErrInvalidPayload, err))
	}
	return &out, nil
}

// ParseWidgetCallbackEvent verifies and decodes a WidgetCallbackEvent webhook payload.
func ParseWidgetCallbackEvent(input VerifyWebhookInput) (*WidgetCallbackEvent, error) {
	return ParseWebhook[WidgetCallbackEvent](input)
}

// HTTPWebhookConfig configures VerifyHTTPRequest.
type HTTPWebhookConfig struct {
	// Tolerance overrides DefaultWebhookTolerance (300s). Set negative to disable.
	Tolerance time.Duration

	// MaxBodyBytes overrides DefaultMaxWebhookBodyBytes (1 MiB).
	MaxBodyBytes int64

	// Now optionally overrides time.Now() for deterministic testing.
	Now time.Time
}

// VerifyHTTPRequest reads a bounded request body from r, verifies X-Verifyme-Signature,
// and returns the raw verified payload bytes.
func VerifyHTTPRequest(r *http.Request, secret string, cfg *HTTPWebhookConfig) ([]byte, error) {
	if r == nil || r.Body == nil {
		return nil, newClientError("request body is required", ErrInvalidInput)
	}

	maxBytes := DefaultMaxWebhookBodyBytes
	var tolerance time.Duration
	var now time.Time
	if cfg != nil {
		if cfg.MaxBodyBytes > 0 {
			maxBytes = cfg.MaxBodyBytes
		}
		tolerance = cfg.Tolerance
		now = cfg.Now
	}

	raw, tooLarge, err := readLimited(r.Body, maxBytes)
	if err != nil {
		return nil, newClientError(fmt.Sprintf("read webhook body: %v", err), err)
	}
	if tooLarge {
		return nil, newClientError(fmt.Sprintf("webhook body exceeded limit of %d bytes", maxBytes), ErrInvalidPayload)
	}

	ok := VerifyWebhook(VerifyWebhookInput{
		Payload:   raw,
		Signature: r.Header.Get(WebhookSignatureHeader),
		Secret:    secret,
		Tolerance: tolerance,
		Now:       now,
	})
	if !ok {
		return nil, newClientError("webhook signature is invalid or expired", ErrInvalidSignature)
	}
	return raw, nil
}

func computeWebhookMAC(secret string, ts int64, payload []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte{'.'})
	mac.Write(payload)
	return mac.Sum(nil)
}

func parseSignatureHeader(header string) (int64, []string, bool) {
	var (
		hasTS bool
		ts    int64
		sigs  []string
	)
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, found := strings.Cut(part, "=")
		if !found {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil || parsed < 0 {
				return 0, nil, false
			}
			ts = parsed
			hasTS = true
		case "v1":
			if v != "" {
				sigs = append(sigs, v)
			}
		}
	}
	if !hasTS {
		return 0, nil, false
	}
	return ts, sigs, true
}
