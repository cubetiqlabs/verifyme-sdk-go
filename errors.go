package verifyme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrInvalidConfig indicates invalid client configuration (missing API key or malformed base URL).
	ErrInvalidConfig = errors.New("verifyme: invalid configuration")

	// ErrInvalidInput indicates a missing or invalid required parameter on a request.
	ErrInvalidInput = errors.New("verifyme: invalid input")

	// ErrInvalidSignature indicates a webhook signature failed verification or expired.
	ErrInvalidSignature = errors.New("verifyme: webhook signature is invalid or expired")

	// ErrInvalidPayload indicates a webhook payload is too large or could not be decoded as JSON.
	ErrInvalidPayload = errors.New("verifyme: webhook payload is invalid")
)

// ProblemBody represents an RFC 9457 Problem Details error payload returned by Verifyme.
type ProblemBody struct {
	Type     string `json:"type,omitempty"`
	Title    string `json:"title,omitempty"`
	Status   int    `json:"status,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
	TraceID  string `json:"trace_id,omitempty"`
}

// Error represents a structured error from the Verifyme API or SDK.
// Status is 0 when there is no HTTP response (validation, network, or timeout error).
type Error struct {
	Status     int
	Message    string
	TraceID    string
	RetryAfter time.Duration
	Problem    *ProblemBody
	Body       []byte
	Err        error
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.TraceID != "" && e.Status > 0 {
		return fmt.Sprintf("verifyme: %s (status=%d, trace_id=%s)", e.Message, e.Status, e.TraceID)
	}
	if e.Status > 0 {
		return fmt.Sprintf("verifyme: %s (status=%d)", e.Message, e.Status)
	}
	return fmt.Sprintf("verifyme: %s", e.Message)
}

// Unwrap returns the underlying sentinel or transport error, enabling errors.Is and errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsStatus reports whether the error carries the given HTTP status code.
func (e *Error) IsStatus(status int) bool {
	return e != nil && e.Status == status
}

// Retryable reports whether the failed operation is safe/appropriate to retry:
// HTTP 429 (Too Many Requests), HTTP 5xx (Server Error), or a network failure or timeout.
// Invalid configuration, input or webhooks, and calls whose context was canceled, are not
// retryable: the same call would fail again. After a timeout on Send the message may
// already have been delivered.
func (e *Error) Retryable() bool {
	if e == nil {
		return false
	}
	if e.Status == 0 {
		for _, permanent := range []error{
			ErrInvalidConfig, ErrInvalidInput, ErrInvalidSignature, ErrInvalidPayload, context.Canceled,
		} {
			if errors.Is(e.Err, permanent) {
				return false
			}
		}
		return true
	}
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// AsError extracts a *Error from err using errors.As.
func AsError(err error) (*Error, bool) {
	var target *Error
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}

func newClientError(message string, wrapped error) *Error {
	return &Error{
		Status:  0,
		Message: message,
		Err:     wrapped,
	}
}

func parseAPIError(status int, headers http.Header, body []byte) *Error {
	apiErr := &Error{
		Status:     status,
		Message:    fmt.Sprintf("Verifyme returned HTTP %d", status),
		TraceID:    strings.TrimSpace(headers.Get("x-request-id")),
		RetryAfter: parseRetryAfter(headers.Get("Retry-After")),
		Body:       body,
	}

	if len(body) > 0 {
		var problem ProblemBody
		if err := json.Unmarshal(body, &problem); err == nil {
			if problem.Type != "" || problem.Title != "" || problem.Detail != "" || problem.TraceID != "" || problem.Instance != "" {
				if problem.Status == 0 {
					problem.Status = status
				}
				apiErr.Problem = &problem
			}
			switch {
			case problem.Detail != "":
				apiErr.Message = problem.Detail
			case problem.Title != "":
				apiErr.Message = problem.Title
			}
			if problem.TraceID != "" {
				apiErr.TraceID = problem.TraceID
			}
		}
	}

	return apiErr
}

// parseRetryAfter parses Retry-After as positive seconds or an HTTP-date.
func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil {
		if secs > 0 {
			return time.Duration(secs * float64(time.Second))
		}
		return 0
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
