package verifyme_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

func TestWebhookSignVerifyAndParse(t *testing.T) {
	secret := "whsec_test_super_secret"
	now := time.Unix(1790000000, 0)
	payload := []byte(`{"event":"verification.succeeded","session_id":"ws_1","verification_id":"ver_1","business_id":"biz_1","mode":"live","target":"+85512345678","verified_at":"2026-12-07T00:00:00Z"}`)

	sig := verifyme.SignWebhook(secret, now, payload)

	// Valid signature within tolerance.
	if !verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{
		Payload:   payload,
		Signature: sig,
		Secret:    secret,
		Now:       now.Add(60 * time.Second),
	}) {
		t.Fatal("expected valid webhook signature to verify")
	}

	// Tampered payload must fail.
	if verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{
		Payload:   append(payload, ' '),
		Signature: sig,
		Secret:    secret,
		Now:       now,
	}) {
		t.Fatal("expected tampered payload to fail verification")
	}

	// Expired signature beyond 300s default tolerance must fail.
	if verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{
		Payload:   payload,
		Signature: sig,
		Secret:    secret,
		Now:       now.Add(301 * time.Second),
	}) {
		t.Fatal("expected expired signature to fail verification")
	}

	// Disabling tolerance with negative value allows older timestamps.
	if !verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{
		Payload:   payload,
		Signature: sig,
		Secret:    secret,
		Tolerance: -1,
		Now:       now.Add(24 * time.Hour),
	}) {
		t.Fatal("expected signature to verify when tolerance is disabled")
	}

	// ParseWidgetCallbackEvent decodes typed event.
	evt, err := verifyme.ParseWidgetCallbackEvent(verifyme.VerifyWebhookInput{
		Payload:   payload,
		Signature: sig,
		Secret:    secret,
		Now:       now,
	})
	if err != nil {
		t.Fatalf("ParseWidgetCallbackEvent: %v", err)
	}
	if evt.Event != verifyme.EventVerificationSucceeded || evt.SessionID != "ws_1" {
		t.Fatalf("unexpected event: %+v", evt)
	}

	// Invalid signature returns ErrInvalidSignature.
	if _, err := verifyme.ParseWidgetCallbackEvent(verifyme.VerifyWebhookInput{
		Payload:   payload,
		Signature: "t=1790000000,v1=deadbeef",
		Secret:    secret,
		Now:       now,
	}); !errors.Is(err, verifyme.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Valid signature over invalid JSON returns ErrInvalidPayload.
	badJSON := []byte(`{not-json`)
	badSig := verifyme.SignWebhook(secret, now, badJSON)
	if _, err := verifyme.ParseWidgetCallbackEvent(verifyme.VerifyWebhookInput{
		Payload:   badJSON,
		Signature: badSig,
		Secret:    secret,
		Now:       now,
	}); !errors.Is(err, verifyme.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload, got %v", err)
	}
}

func TestVerifyHTTPRequest(t *testing.T) {
	secret := "whsec_http_secret"
	now := time.Unix(1790000500, 0)
	body := []byte(`{"event":"verification.succeeded","session_id":"ws_2"}`)

	req := httptest.NewRequest(http.MethodPost, "/webhooks/verifyme", bytes.NewReader(body))
	req.Header.Set(verifyme.WebhookSignatureHeader, verifyme.SignWebhook(secret, now, body))

	got, err := verifyme.VerifyHTTPRequest(req, secret, &verifyme.HTTPWebhookConfig{Now: now})
	if err != nil {
		t.Fatalf("VerifyHTTPRequest: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body mismatch: got %q, want %q", got, body)
	}
}

const webhookSecret = "whsec_test"

func signedRequest(body []byte, at time.Time) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/webhooks/verifyme", bytes.NewReader(body))
	req.Header.Set(verifyme.WebhookSignatureHeader, verifyme.SignWebhook(webhookSecret, at, body))
	return req
}

// A fixed vector, computed independently with openssl, so a change to the signing
// scheme cannot pass by agreeing with itself.
func TestSignWebhookKnownVector(t *testing.T) {
	got := verifyme.SignWebhook("whsec_test", time.Unix(1790000000, 0), []byte(`{"event":"verification.succeeded"}`))
	want := "t=1790000000,v1=e17688ba78d3049a2e9857e72d2cee58ddd5076af62d9188273f76ec1cb6e460"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestVerifyWebhookSignatureHeader(t *testing.T) {
	now := time.Unix(1790000000, 0)
	payload := []byte(`{}`)
	valid := verifyme.SignWebhook(webhookSecret, now, payload)
	mac := valid[len("t=1790000000,"):]
	zeros := "v1=" + strings.Repeat("0", 64)

	for name, tt := range map[string]struct {
		header string
		want   bool
	}{
		"valid":                    {valid, true},
		"spaces around parts":      {"t=1790000000 , " + mac, true},
		"unknown scheme ignored":   {valid + ",v0=abc", true},
		"any of several v1":        {"t=1790000000," + zeros + "," + mac, true},
		"no matching v1":           {"t=1790000000," + zeros, false},
		"empty":                    {"", false},
		"no timestamp":             {mac, false},
		"no signature":             {"t=1790000000", false},
		"timestamp not a number":   {"t=soon," + mac, false},
		"negative timestamp":       {"t=-1," + mac, false},
		"timestamp overflow":       {"t=99999999999999999999," + mac, false},
		"timestamp was not signed": {"t=1790000001," + mac, false},
		"not hex":                  {"t=1790000000,v1=" + strings.Repeat("z", 64), false},
		"truncated":                {valid[:len(valid)-2], false},
	} {
		t.Run(name, func(t *testing.T) {
			got := verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{
				Payload: payload, Signature: tt.header, Secret: webhookSecret, Now: now,
			})
			if got != tt.want {
				t.Errorf("VerifyWebhook(%q) = %v, want %v", tt.header, got, tt.want)
			}
		})
	}
}

func TestVerifyWebhookRejectsFutureTimestamp(t *testing.T) {
	now := time.Unix(1790000000, 0)
	if verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{
		Signature: verifyme.SignWebhook(webhookSecret, now.Add(301*time.Second), nil), Secret: webhookSecret, Now: now,
	}) {
		t.Fatal("accepted a signature dated beyond the tolerance")
	}
}

func TestVerifyWebhookRejectsEmptySecret(t *testing.T) {
	now := time.Unix(1790000000, 0)
	if verifyme.VerifyWebhook(verifyme.VerifyWebhookInput{Signature: verifyme.SignWebhook("", now, nil), Now: now}) {
		t.Fatal("accepted a signature made with an empty secret")
	}
}

func TestVerifyHTTPRequestRejects(t *testing.T) {
	now := time.Unix(1790000000, 0)
	body := []byte(`{"event":"verification.succeeded"}`)

	unsigned := signedRequest(body, now)
	unsigned.Header.Del(verifyme.WebhookSignatureHeader)

	for name, tt := range map[string]struct {
		req  *http.Request
		cfg  verifyme.HTTPWebhookConfig
		want error
	}{
		"nil request":    {nil, verifyme.HTTPWebhookConfig{Now: now}, verifyme.ErrInvalidInput},
		"unsigned":       {unsigned, verifyme.HTTPWebhookConfig{Now: now}, verifyme.ErrInvalidSignature},
		"expired":        {signedRequest(body, now), verifyme.HTTPWebhookConfig{Now: now.Add(time.Hour)}, verifyme.ErrInvalidSignature},
		"body too large": {signedRequest(body, now), verifyme.HTTPWebhookConfig{Now: now, MaxBodyBytes: int64(len(body)) - 1}, verifyme.ErrInvalidPayload},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := verifyme.VerifyHTTPRequest(tt.req, webhookSecret, &tt.cfg)
			if raw != nil || !errors.Is(err, tt.want) {
				t.Fatalf("got %q, %v; want %v", raw, err, tt.want)
			}
		})
	}
}
