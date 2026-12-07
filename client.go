package verifyme

import (
	"context"
	"net/http"
	"net/url"
	"os"
)

// Client is a thread-safe Verifyme API client.
// Create one instance with New, NewWithConfig, or NewFromEnv and reuse it across goroutines
// to take advantage of HTTP/2 and TCP connection pooling.
type Client struct {
	http *transport

	// Widget provides hosted widget session creation and proof redemption.
	Widget *WidgetService

	// OTP provides TOTP secret generation and code verification.
	OTP *OTPService

	// BotAuth provides Telegram Bot / QR-code challenge flows.
	BotAuth *BotAuthService
}

// New creates a Client with the given API key and optional functional Options.
func New(apiKey string, opts ...Option) (*Client, error) {
	cfg := Config{APIKey: apiKey}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return NewWithConfig(cfg)
}

// NewWithConfig creates a Client from an explicit Config struct.
func NewWithConfig(cfg Config) (*Client, error) {
	tr, err := newTransport(cfg)
	if err != nil {
		return nil, err
	}
	c := &Client{http: tr}
	c.Widget = &WidgetService{http: tr}
	c.OTP = &OTPService{http: tr}
	c.BotAuth = &BotAuthService{http: tr}
	return c, nil
}

// NewFromEnv creates a Client reading VERIFYME_API_KEY and optional VERIFYME_URL
// from environment variables. Any provided Option overrides environment defaults.
func NewFromEnv(opts ...Option) (*Client, error) {
	cfg := Config{
		APIKey:  os.Getenv(EnvAPIKey),
		BaseURL: os.Getenv(EnvBaseURL),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return NewWithConfig(cfg)
}

// Send initiates a verification challenge via POST /api/v1/verify.
func (c *Client) Send(ctx context.Context, input SendInput) (*Sent, error) {
	target, err := requireNonEmpty(input.Target, "target")
	if err != nil {
		return nil, err
	}
	input.Target = target

	var out Sent
	if err := c.http.doJSON(ctx, http.MethodPost, "/api/v1/verify", input, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Check verifies a user-submitted code against a token via POST /api/v1/verify/check.
//
// Matching @cubis/verifyme behavior, an HTTP 400 response (e.g. wrong or expired code)
// does not return an error; instead it returns &CheckResult{Success: false, Message: ..., TraceID: ...}.
// All other HTTP errors (401, 429, 5xx) and transport failures return *Error.
func (c *Client) Check(ctx context.Context, input CheckInput) (*CheckResult, error) {
	token, err := requireNonEmpty(input.Token, "token")
	if err != nil {
		return nil, err
	}
	code, err := requireNonEmpty(input.Code, "code")
	if err != nil {
		return nil, err
	}
	input.Token = token
	input.Code = code

	var out CheckResult
	if err := c.http.doJSON(ctx, http.MethodPost, "/api/v1/verify/check", input, &out); err != nil {
		if apiErr, ok := AsError(err); ok && apiErr.IsStatus(http.StatusBadRequest) {
			return &CheckResult{
				Success: false,
				Message: apiErr.Message,
				TraceID: apiErr.TraceID,
			}, nil
		}
		return nil, err
	}
	return &out, nil
}

// Status retrieves the current verification status for token via GET /api/v1/verify/{token}.
func (c *Client) Status(ctx context.Context, token string) (*VerificationStatus, error) {
	cleanToken, err := requireNonEmpty(token, "token")
	if err != nil {
		return nil, err
	}

	var out VerificationStatus
	path := "/api/v1/verify/" + url.PathEscape(cleanToken)
	if err := c.http.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
