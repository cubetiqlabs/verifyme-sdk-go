package verifyme

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type transport struct {
	baseURL          string
	baseOrigin       *url.URL
	apiKey           string
	userAgent        string
	timeout          time.Duration
	maxResponseBytes int64
	doer             HTTPDoer
}

func newTransport(cfg Config) (*transport, error) {
	apiKey, err := requireNonEmpty(cfg.APIKey, "apiKey")
	if err != nil {
		return nil, newClientError(err.Error(), ErrInvalidConfig)
	}

	rawBase := cfg.BaseURL
	if strings.TrimSpace(rawBase) == "" {
		rawBase = DefaultBaseURL
	}
	normalizedBase, parsedBase, err := normalizeBaseURL(rawBase)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxResponseBytes
	}

	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	doer := cfg.HTTPClient
	if doer == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.TLSConfig != nil {
			tlsCfg = cfg.TLSConfig.Clone()
			if tlsCfg.MinVersion == 0 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
		}

		baseTransport := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig:       tlsCfg,
		}

		doer = &http.Client{
			Transport: baseTransport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return http.ErrUseLastResponse
				}
				if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
					req.Header.Del("x-api-key")
					req.Header.Del("Authorization")
				}
				return nil
			},
		}
	}

	return &transport{
		baseURL:          normalizedBase,
		baseOrigin:       parsedBase,
		apiKey:           apiKey,
		userAgent:        ua,
		timeout:          timeout,
		maxResponseBytes: maxResp,
		doer:             doer,
	}, nil
}

// doJSON sends reqBody as JSON and decodes a 2xx JSON response into out.
func (t *transport) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	status, rawBody, err := t.do(ctx, method, path, "application/json", reqBody)
	if err != nil {
		return err
	}
	if out != nil && len(rawBody) > 0 {
		if err := json.Unmarshal(rawBody, out); err != nil {
			apiErr := newClientError(fmt.Sprintf("decode JSON response: %v", err), err)
			apiErr.Status = status
			return apiErr
		}
	}
	return nil
}

// do sends one request and returns the status and raw body of a 2xx response.
func (t *transport) do(ctx context.Context, method, path, accept string, reqBody any) (int, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if t.timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}

	var bodyReader io.Reader
	var contentLen int64
	hasBody := reqBody != nil
	if hasBody {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, newClientError(fmt.Sprintf("marshal request body: %v", err), err)
		}
		bodyReader = bytes.NewReader(encoded)
		contentLen = int64(len(encoded))
	}

	req, err := http.NewRequestWithContext(reqCtx, method, t.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, newClientError(fmt.Sprintf("build HTTP request: %v", err), err)
	}
	if hasBody {
		req.ContentLength = contentLen
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("x-api-key", t.apiKey)
	req.Header.Set("User-Agent", t.userAgent)

	resp, err := t.doer.Do(req)
	if err != nil {
		return 0, nil, newClientError(fmt.Sprintf("request failed: %v", err), err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	rawBody, tooLarge, err := readLimited(resp.Body, t.maxResponseBytes)
	if err != nil {
		return 0, nil, newClientError(fmt.Sprintf("read response body: %v", err), err)
	}
	if tooLarge {
		apiErr := newClientError(fmt.Sprintf("response body exceeded limit of %d bytes", t.maxResponseBytes), nil)
		apiErr.Status = resp.StatusCode
		return 0, nil, apiErr
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, nil, parseAPIError(resp.StatusCode, resp.Header, rawBody)
	}
	return resp.StatusCode, rawBody, nil
}

// readLimited reads r up to limit bytes and reports whether more were available.
func readLimited(r io.Reader, limit int64) (body []byte, tooLarge bool, err error) {
	readCap := limit
	if readCap < math.MaxInt64 {
		readCap++ // one extra byte tells "exactly at the limit" from "over it"
	}
	body, err = io.ReadAll(io.LimitReader(r, readCap))
	return body, int64(len(body)) > limit, err
}

func normalizeBaseURL(raw string) (string, *url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil, newClientError("baseURL is required", ErrInvalidConfig)
	}
	trimmed = strings.TrimRight(trimmed, "/")

	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", nil, newClientError(fmt.Sprintf("invalid baseURL %q", raw), ErrInvalidConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", nil, newClientError(fmt.Sprintf("baseURL must use http or https scheme, got %q", u.Scheme), ErrInvalidConfig)
	}
	if u.User != nil {
		return "", nil, newClientError("baseURL must not contain embedded credentials", ErrInvalidConfig)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", nil, newClientError("baseURL must not contain query parameters or fragments", ErrInvalidConfig)
	}
	return trimmed, u, nil
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func requireNonEmpty(value, name string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", newClientError(fmt.Sprintf("%s is required", name), ErrInvalidInput)
	}
	return trimmed, nil
}
