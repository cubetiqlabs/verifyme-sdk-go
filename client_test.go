package verifyme_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

func TestNewValidationAndFromEnv(t *testing.T) {
	if _, err := verifyme.New(""); !errors.Is(err, verifyme.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty apiKey, got %v", err)
	}
	if _, err := verifyme.New("vm_key", verifyme.WithBaseURL("ftp://bad.example.com")); !errors.Is(err, verifyme.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for non-http scheme, got %v", err)
	}
	if _, err := verifyme.New("vm_key", verifyme.WithBaseURL("https://user:pass@verifyme.cubis.tech")); !errors.Is(err, verifyme.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for embedded credentials, got %v", err)
	}

	t.Setenv(verifyme.EnvAPIKey, "vm_env_key")
	t.Setenv(verifyme.EnvBaseURL, "https://custom.verifyme.example///")

	c, err := verifyme.NewFromEnv()
	if err != nil {
		t.Fatalf("NewFromEnv failed: %v", err)
	}
	if c == nil || c.Widget == nil || c.OTP == nil || c.BotAuth == nil {
		t.Fatal("expected initialized sub-services")
	}
}

func TestSendCheckAndStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "vm_test_key" {
			t.Errorf("unexpected x-api-key: %q", r.Header.Get("x-api-key"))
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("expected Accept: application/json, got %q", r.Header.Get("Accept"))
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/verify":
			var in verifyme.SendInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Fatalf("decode send input: %v", err)
			}
			if in.Target != "+85512345678" || in.Client == nil || in.Client.IP != "203.0.113.10" {
				t.Errorf("unexpected send input: %+v", in)
			}
			_ = json.NewEncoder(w).Encode(verifyme.Sent{
				Token:   "tok_123",
				Exp:     1790000000,
				TraceID: "tr_send",
			})

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/verify/check":
			var in verifyme.CheckInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Code == "000000" {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(verifyme.ProblemBody{
					Title:   "Bad Request",
					Status:  400,
					Detail:  "invalid or expired code",
					TraceID: "tr_bad_code",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(verifyme.CheckResult{
				Success: true,
				Message: "verified",
				Token:   in.Token,
				TraceID: "tr_ok",
			})

		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v1/verify/tok%2Fspecial":
			_ = json.NewEncoder(w).Encode(verifyme.VerificationStatus{
				Status:    verifyme.StatusVerified,
				Target:    "+85512345678",
				CreatedAt: 1789999000,
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := verifyme.New("vm_test_key", verifyme.WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	sent, err := client.Send(ctx, verifyme.SendInput{
		Target:   "+85512345678",
		Provider: verifyme.ProviderSMS,
		Length:   6,
		Timeout:  120,
		Client:   &verifyme.ClientInfo{IP: "203.0.113.10", UserAgent: "TestAgent/1.0"},
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if sent.Token != "tok_123" || sent.TraceID != "tr_send" {
		t.Fatalf("unexpected Sent: %+v", sent)
	}

	// HTTP 400 on Check must return CheckResult{Success: false} with nil error.
	badRes, err := client.Check(ctx, verifyme.CheckInput{Token: "tok_123", Code: "000000"})
	if err != nil {
		t.Fatalf("Check with 400 should not return error, got: %v", err)
	}
	if badRes.Success || badRes.Message != "invalid or expired code" || badRes.TraceID != "tr_bad_code" {
		t.Fatalf("unexpected 400 CheckResult: %+v", badRes)
	}

	okRes, err := client.Check(ctx, verifyme.CheckInput{Token: "tok_123", Code: "123456"})
	if err != nil || !okRes.Success {
		t.Fatalf("Check valid: res=%+v err=%v", okRes, err)
	}

	st, err := client.Status(ctx, "tok/special")
	if err != nil || st.Status != verifyme.StatusVerified {
		t.Fatalf("Status: st=%+v err=%v", st, err)
	}
}

func TestWidgetOTPAndBotAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/widget/sessions":
			_ = json.NewEncoder(w).Encode(verifyme.WidgetSession{
				SessionID:   "ws_1",
				WidgetToken: "wt_1",
				ExpiresAt:   1790000100,
				TraceID:     "tr_ws",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/widget/redeem":
			_ = json.NewEncoder(w).Encode(verifyme.RedeemedWidgetSession{
				Verified:       true,
				SessionID:      "ws_1",
				VerificationID: "ver_1",
				Target:         "alice@example.com",
				Mode:           verifyme.ModeLive,
				VerifiedAt:     1790000050,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/otp/generate":
			_ = json.NewEncoder(w).Encode(verifyme.GeneratedTotp{
				Secret: "JBSWY3DPEHPK3PXP",
				URL:    "otpauth://totp/Zent:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Zent",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/otp/verify":
			_ = json.NewEncoder(w).Encode(verifyme.VerifiedTotp{Valid: true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/verify/botauth":
			_ = json.NewEncoder(w).Encode(verifyme.BotAuthCreated{
				State: "st_abc",
				Exp:   1790000200,
				Link:  "https://t.me/verifyme_bot?start=st_abc",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/verify/botauth/st_abc":
			_ = json.NewEncoder(w).Encode(verifyme.BotAuthState{
				Target: "@alice",
				Status: verifyme.BotAuthStatusVerified,
				Data:   json.RawMessage(`{"chat_id":12345}`),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, _ := verifyme.New("vm_key", verifyme.WithBaseURL(srv.URL))
	ctx := context.Background()

	ws, err := client.Widget.CreateSession(ctx, verifyme.CreateWidgetSessionInput{
		Target:          "alice@example.com",
		Origin:          "https://app.example.com",
		ClientReference: "order-42",
	})
	if err != nil || ws.SessionID != "ws_1" {
		t.Fatalf("CreateSession: %+v, err=%v", ws, err)
	}

	// Reject non-ASCII or >128 char client_reference.
	if _, err := client.Widget.CreateSession(ctx, verifyme.CreateWidgetSessionInput{
		Target:          "alice@example.com",
		Origin:          "https://app.example.com",
		ClientReference: strings.Repeat("a", 129),
	}); !errors.Is(err, verifyme.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for long client_reference, got %v", err)
	}

	redeemed, err := client.Widget.Redeem(ctx, "proof_xyz")
	if err != nil || !redeemed.Verified || redeemed.Mode != verifyme.ModeLive {
		t.Fatalf("Redeem: %+v, err=%v", redeemed, err)
	}

	gen, err := client.OTP.Generate(ctx, verifyme.GenerateTotpInput{
		Issuer:      "Zent",
		AccountName: "alice@example.com",
	})
	if err != nil || gen.Secret == "" {
		t.Fatalf("OTP.Generate: %+v, err=%v", gen, err)
	}

	ver, err := client.OTP.Verify(ctx, verifyme.VerifyTotpInput{
		Secret: gen.Secret,
		Code:   "123456",
	})
	if err != nil || !ver.Valid {
		t.Fatalf("OTP.Verify: %+v, err=%v", ver, err)
	}

	ba, err := client.BotAuth.Create(ctx, verifyme.CreateBotAuthInput{
		Target: "@alice",
		Type:   verifyme.BotAuthTypeTelegramBot,
	})
	if err != nil || ba.State != "st_abc" {
		t.Fatalf("BotAuth.Create: %+v, err=%v", ba, err)
	}

	st, err := client.BotAuth.State(ctx, "st_abc")
	if err != nil || st.Status != verifyme.BotAuthStatusVerified {
		t.Fatalf("BotAuth.State: %+v, err=%v", st, err)
	}
}

func TestRateLimitErrorAndRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.Header().Set("x-request-id", "req_999")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(verifyme.ProblemBody{
			Title:  "Too Many Requests",
			Detail: "Rate limit exceeded",
		})
	}))
	defer srv.Close()

	client, _ := verifyme.New("vm_key", verifyme.WithBaseURL(srv.URL))
	_, err := client.Status(context.Background(), "tok_1")
	apiErr, ok := verifyme.AsError(err)
	if !ok {
		t.Fatalf("expected *verifyme.Error, got %v", err)
	}
	if !apiErr.Retryable() {
		t.Error("expected 429 error to be retryable")
	}
	if apiErr.RetryAfter != 45*time.Second {
		t.Errorf("expected RetryAfter=45s, got %v", apiErr.RetryAfter)
	}
	if apiErr.TraceID != "req_999" {
		t.Errorf("expected fallback trace_id from x-request-id, got %q", apiErr.TraceID)
	}
}

func TestResponseBodyLimitProtection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
	}))
	defer srv.Close()

	client, _ := verifyme.New("vm_key",
		verifyme.WithBaseURL(srv.URL),
		verifyme.WithMaxResponseBytes(512),
	)
	_, err := client.Status(context.Background(), "tok_1")
	if err == nil {
		t.Fatal("expected error when response exceeds MaxResponseBytes")
	}
}
