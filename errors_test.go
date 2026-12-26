package verifyme_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

func assertRetryable(t *testing.T, err error, want bool) {
	t.Helper()
	apiErr, ok := verifyme.AsError(err)
	if !ok {
		t.Fatalf("expected *verifyme.Error, got %v", err)
	}
	if apiErr.Retryable() != want {
		t.Errorf("Retryable() = %v, want %v for %v", !want, want, err)
	}
}

func TestInvalidInputIsNotRetryable(t *testing.T) {
	client, _ := stubAPI(t, 200, `{}`)
	_, err := client.Send(context.Background(), verifyme.SendInput{})
	assertRetryable(t, err, false)
}

func TestInvalidWebhookSignatureIsNotRetryable(t *testing.T) {
	_, err := verifyme.ParseWidgetCallbackEvent(verifyme.VerifyWebhookInput{Secret: "s", Signature: "bad"})
	assertRetryable(t, err, false)
}

func TestCanceledRequestIsNotRetryable(t *testing.T) {
	client, _ := stubAPI(t, 200, `{}`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.Status(ctx, "tok")
	assertRetryable(t, err, false)
}

func TestTimeoutIsRetryable(t *testing.T) {
	client, _ := stubAPI(t, 200, `{}`)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := client.Status(ctx, "tok")
	assertRetryable(t, err, true)
}

// The API accepted the send, so retrying would deliver a second message.
func TestUnreadableSuccessResponseIsNotRetryable(t *testing.T) {
	for name, response := range map[string]string{
		"not JSON":  `<html>`,
		"too large": `{"token":"` + string(bytes.Repeat([]byte("x"), 600)) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(response))
			}))
			defer srv.Close()
			client, err := verifyme.New("vm_key", verifyme.WithBaseURL(srv.URL), verifyme.WithMaxResponseBytes(512))
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Send(context.Background(), verifyme.SendInput{Target: "+85512345678"})
			assertRetryable(t, err, false)
			if apiErr, _ := verifyme.AsError(err); !apiErr.IsStatus(http.StatusOK) {
				t.Errorf("Status = %d, want 200: the request reached the API", apiErr.Status)
			}
		})
	}
}

func TestMaxInt64ResponseLimitStillReadsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"token":"tok","exp":1,"trace_id":"tr"}`))
	}))
	defer srv.Close()
	client, err := verifyme.New("vm_key", verifyme.WithBaseURL(srv.URL), verifyme.WithMaxResponseBytes(math.MaxInt64))
	if err != nil {
		t.Fatal(err)
	}
	sent, err := client.Send(context.Background(), verifyme.SendInput{Target: "+85512345678"})
	if err != nil || sent.Token != "tok" {
		t.Fatalf("Send = %+v, %v; want token tok", sent, err)
	}
}

func TestMaxInt64WebhookLimitStillReadsBody(t *testing.T) {
	now := time.Unix(1790000000, 0)
	body := []byte(`{"event":"verification.succeeded"}`)
	got, err := verifyme.VerifyHTTPRequest(signedRequest(body, now), webhookSecret,
		&verifyme.HTTPWebhookConfig{Now: now, MaxBodyBytes: math.MaxInt64})
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("got %q, %v; want the signed body", got, err)
	}
}

func TestWebhookDecodeErrorKeepsItsCause(t *testing.T) {
	now := time.Unix(1790000000, 0)
	payload := []byte(`{"event":42}`)
	_, err := verifyme.ParseWidgetCallbackEvent(verifyme.VerifyWebhookInput{
		Payload: payload, Signature: verifyme.SignWebhook(webhookSecret, now, payload), Secret: webhookSecret, Now: now,
	})
	var typeErr *json.UnmarshalTypeError
	if !errors.Is(err, verifyme.ErrInvalidPayload) || !errors.As(err, &typeErr) {
		t.Fatalf("err = %v, want ErrInvalidPayload wrapping the JSON error", err)
	}
}
