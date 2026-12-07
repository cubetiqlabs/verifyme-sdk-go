package verifyme_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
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
