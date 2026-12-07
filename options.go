package verifyme

import (
	"crypto/tls"
	"net/http"
	"time"
)

// HTTPDoer abstracts *http.Client for custom transports and unit testing.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Config holds client configuration values when using NewWithConfig.
type Config struct {
	// APIKey authenticates requests using the x-api-key header. Required.
	APIKey string

	// BaseURL overrides DefaultBaseURL ("https://verifyme.cubis.tech").
	BaseURL string

	// Timeout sets the per-request timeout. Defaults to DefaultTimeout (15s).
	Timeout time.Duration

	// UserAgent overrides DefaultUserAgent.
	UserAgent string

	// MaxResponseBytes caps response body size. Defaults to DefaultMaxResponseBytes (10 MiB).
	MaxResponseBytes int64

	// HTTPClient optionally supplies a custom HTTPDoer.
	HTTPClient HTTPDoer

	// TLSConfig optionally customizes TLS on the default transport (ignored when HTTPClient is set).
	// MinVersion is enforced to at least TLS 1.2 unless explicitly overridden.
	TLSConfig *tls.Config
}

// Option customizes a Client created with New or NewFromEnv.
type Option func(*Config)

// WithBaseURL sets the Verifyme API base URL.
func WithBaseURL(baseURL string) Option {
	return func(c *Config) {
		c.BaseURL = baseURL
	}
}

// WithTimeout sets the per-request timeout.
func WithTimeout(timeout time.Duration) Option {
	return func(c *Config) {
		c.Timeout = timeout
	}
}

// WithUserAgent sets a custom User-Agent header value.
func WithUserAgent(userAgent string) Option {
	return func(c *Config) {
		c.UserAgent = userAgent
	}
}

// WithMaxResponseBytes sets the maximum allowed HTTP response body size in bytes.
func WithMaxResponseBytes(limit int64) Option {
	return func(c *Config) {
		c.MaxResponseBytes = limit
	}
}

// WithHTTPClient supplies a custom HTTPDoer (such as a configured *http.Client or test mock).
func WithHTTPClient(doer HTTPDoer) Option {
	return func(c *Config) {
		c.HTTPClient = doer
	}
}

// WithTLSConfig supplies a custom *tls.Config for the default HTTP transport.
func WithTLSConfig(tlsCfg *tls.Config) Option {
	return func(c *Config) {
		c.TLSConfig = tlsCfg
	}
}
