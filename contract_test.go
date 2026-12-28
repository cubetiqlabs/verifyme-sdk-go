package verifyme_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

// These tests pin the wire format to literal JSON taken from the Verifyme OpenAPI
// spec. Encoding fixtures with the SDK's own types would hide a wrong field name.

type recordedRequest struct {
	method string
	path   string
	accept string
	body   string
}

// stubAPI answers every request with one canned response and records what it received.
func stubAPI(t *testing.T, status int, response string) (*verifyme.Client, *recordedRequest) {
	t.Helper()
	got := &recordedRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		*got = recordedRequest{r.Method, r.URL.EscapedPath(), r.Header.Get("Accept"), string(raw)}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	client, err := verifyme.New("vm_test_key", verifyme.WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	return client, got
}

func assertJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("request body %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("request body\n got %s\nwant %s", got, want)
	}
}

func TestWireFormatMatchesSpec(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name     string
		status   int
		response string
		call     func(*verifyme.Client) (any, error)
		method   string
		path     string
		body     string // "" when the request has none
		want     any
	}{
		{
			name: "send with every field", status: 200,
			response: `{"token":"tok","exp":1790000000,"trace_id":"tr","added_later":true}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.Send(ctx, verifyme.SendInput{
					Target: "ada@example.com", Provider: "email:resend", Timeout: 120, Length: 6,
					Template: "Code {{code}}", TemplateID: "sign-in", Callback: "https://cb.example.com",
					Locale: "pt-BR", Method: verifyme.MethodLink, LinkURL: "https://app.example.com/auth",
					Origin: "https://app.example.com", Code: "482915", SendOnly: true,
					Client: &verifyme.ClientInfo{IP: "203.0.113.10", UserAgent: "UA"},
				})
			},
			method: "POST", path: "/api/v1/verify",
			body: `{"target":"ada@example.com","provider":"email:resend","timeout":120,"length":6,
				"template":"Code {{code}}","template_id":"sign-in","callback":"https://cb.example.com",
				"locale":"pt-BR","method":"link","link_url":"https://app.example.com/auth",
				"origin":"https://app.example.com","code":"482915","send_only":true,
				"client":{"ip":"203.0.113.10","user_agent":"UA"}}`,
			want: &verifyme.Sent{Token: "tok", Exp: 1790000000, TraceID: "tr"},
		},
		{
			name: "send omits unset options", status: 200, response: `{"token":"tok","exp":1,"trace_id":"tr"}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.Send(ctx, verifyme.SendInput{Target: "+85512345678"})
			},
			method: "POST", path: "/api/v1/verify", body: `{"target":"+85512345678"}`,
			want: &verifyme.Sent{Token: "tok", Exp: 1, TraceID: "tr"},
		},
		{
			name: "check", status: 200, response: `{"success":true,"message":"success","token":"tok"}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.Check(ctx, verifyme.CheckInput{Token: "tok", Code: "1234"})
			},
			method: "POST", path: "/api/v1/verify/check", body: `{"token":"tok","code":"1234"}`,
			want: &verifyme.CheckResult{Success: true, Message: "success", Token: "tok"},
		},
		{
			name: "status", status: 200, response: `{"status":"sent","target":"+855*****678","created_at":1789999000}`,
			call:   func(c *verifyme.Client) (any, error) { return c.Status(ctx, "tok") },
			method: "GET", path: "/api/v1/verify/tok",
			want: &verifyme.VerificationStatus{Status: verifyme.StatusSent, Target: "+855*****678", CreatedAt: 1789999000},
		},
		{
			name: "create widget session", status: 201,
			response: `{"session_id":"ws","widget_token":"vw_1","expires_at":1790000100,"trace_id":"tr"}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.Widget.CreateSession(ctx, verifyme.CreateWidgetSessionInput{
					Target: "+85512345678", Origin: "https://app.example.com", Provider: verifyme.ProviderVoice,
					Length: 6, Timeout: 300, Template: "Code {{code}}",
					CallbackURL: "https://cb.example.com", ClientReference: "user_42",
				})
			},
			method: "POST", path: "/api/v1/widget/sessions",
			body: `{"target":"+85512345678","origin":"https://app.example.com","provider":"voice","length":6,
				"timeout":300,"template":"Code {{code}}","callback_url":"https://cb.example.com","client_reference":"user_42"}`,
			want: &verifyme.WidgetSession{SessionID: "ws", WidgetToken: "vw_1", ExpiresAt: 1790000100, TraceID: "tr"},
		},
		{
			name: "redeem widget proof", status: 200,
			response: `{"verified":true,"session_id":"ws","verification_id":"ver","target":"+85512345678",
				"client_reference":"user_42","mode":"test","verified_at":1790000050}`,
			call:   func(c *verifyme.Client) (any, error) { return c.Widget.Redeem(ctx, "vp_1") },
			method: "POST", path: "/api/v1/widget/redeem", body: `{"proof":"vp_1"}`,
			want: &verifyme.RedeemedWidgetSession{
				Verified: true, SessionID: "ws", VerificationID: "ver", Target: "+85512345678",
				ClientReference: "user_42", Mode: verifyme.ModeTest, VerifiedAt: 1790000050,
			},
		},
		{
			name: "generate TOTP", status: 200, response: `{"secret":"ABC","url":"otpauth://totp/x"}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.OTP.Generate(ctx, verifyme.GenerateTotpInput{
					Issuer: "Acme", AccountName: "ada", Secret: "raw", SecretSize: 20, Period: 60, Digits: 8,
				})
			},
			method: "POST", path: "/api/v1/otp/generate",
			body: `{"issuer":"Acme","account_name":"ada","secret":"raw","secret_size":20,"period":60,"digits":8}`,
			want: &verifyme.GeneratedTotp{Secret: "ABC", URL: "otpauth://totp/x"},
		},
		{
			name: "verify TOTP", status: 200, response: `{"valid":true}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.OTP.Verify(ctx, verifyme.VerifyTotpInput{Secret: "ABC", Code: "123456"})
			},
			method: "POST", path: "/api/v1/otp/verify", body: `{"secret":"ABC","code":"123456"}`,
			want: &verifyme.VerifiedTotp{Valid: true},
		},
		{
			name: "verify TOTP with its own period", status: 200, response: `{"valid":true}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.OTP.Verify(ctx, verifyme.VerifyTotpInput{Secret: "ABC", Code: "123456", Period: 90})
			},
			method: "POST", path: "/api/v1/otp/verify", body: `{"secret":"ABC","code":"123456","period":90}`,
			want: &verifyme.VerifiedTotp{Valid: true},
		},
		{
			name: "create bot auth", status: 201,
			response: `{"state":"st","exp":1790000200,"link":"auth_st","qr_link":"https://v.example/genqr/st"}`,
			call: func(c *verifyme.Client) (any, error) {
				return c.BotAuth.Create(ctx, verifyme.CreateBotAuthInput{Target: "+85512345678", Type: verifyme.BotAuthTypeQRCode})
			},
			method: "POST", path: "/api/v1/verify/botauth", body: `{"target":"+85512345678","type":"qr_code"}`,
			want: &verifyme.BotAuthCreated{State: "st", Exp: 1790000200, Link: "auth_st", QRLink: "https://v.example/genqr/st"},
		},
		{
			name: "bot auth state", status: 200, response: `{"target":"+85512345678","status":"rejected","data":{"id":1}}`,
			call:   func(c *verifyme.Client) (any, error) { return c.BotAuth.State(ctx, "st") },
			method: "GET", path: "/api/v1/verify/botauth/st",
			want: &verifyme.BotAuthState{
				Target: "+85512345678", Status: verifyme.BotAuthStatusRejected, Data: json.RawMessage(`{"id":1}`),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, got := stubAPI(t, tt.status, tt.response)
			out, err := tt.call(client)
			if err != nil {
				t.Fatal(err)
			}
			if got.method != tt.method || got.path != tt.path {
				t.Errorf("called %s %s, want %s %s", got.method, got.path, tt.method, tt.path)
			}
			if tt.body == "" {
				if got.body != "" {
					t.Errorf("unexpected request body %s", got.body)
				}
			} else {
				assertJSON(t, got.body, tt.body)
			}
			if !reflect.DeepEqual(out, tt.want) {
				t.Errorf("response\n got %+v\nwant %+v", out, tt.want)
			}
		})
	}
}

// The API's own default is 90 seconds, but the spec promises 30 and /otp/verify
// checks 30-second codes by default, so an omitted period must be sent as 30.
func TestGenerateTotpSendsDocumentedPeriodWhenUnset(t *testing.T) {
	client, got := stubAPI(t, 200, `{"secret":"ABC","url":"otpauth://totp/x"}`)
	if _, err := client.OTP.Generate(context.Background(), verifyme.GenerateTotpInput{Issuer: "Acme", AccountName: "ada"}); err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got.body, `{"issuer":"Acme","account_name":"ada","period":30}`)
}

// The spec marks type optional, but the API answers 500 without it.
func TestBotAuthCreateSendsTelegramBotWhenTypeUnset(t *testing.T) {
	client, got := stubAPI(t, 201, `{"state":"st","exp":1,"link":"https://t.me/bot?start=st"}`)
	if _, err := client.BotAuth.Create(context.Background(), verifyme.CreateBotAuthInput{Target: "+85512345678"}); err != nil {
		t.Fatal(err)
	}
	assertJSON(t, got.body, `{"target":"+85512345678","type":"telegram_bot"}`)
}

// The API sends "data": null until the user has answered.
func TestBotAuthStateHasNoDataWhilePending(t *testing.T) {
	client, _ := stubAPI(t, 200, `{"target":"+85512345678","status":"pending","data":null}`)
	st, err := client.BotAuth.State(context.Background(), "st")
	if err != nil {
		t.Fatal(err)
	}
	if st.Data != nil {
		t.Errorf("Data = %q, want nil", st.Data)
	}
}

func TestBotAuthQRCodeReturnsImageBytes(t *testing.T) {
	png := "\x89PNG\r\n\x1a\n"
	client, got := stubAPI(t, 200, png)
	img, err := client.BotAuth.QRCode(context.Background(), "a/b")
	if err != nil {
		t.Fatal(err)
	}
	if string(img) != png {
		t.Errorf("image = %q, want %q", img, png)
	}
	if got.method != "GET" || got.path != "/api/v1/verify/botauth/genqr/a%2Fb" || got.accept != "image/png" {
		t.Errorf("unexpected request %+v", *got)
	}
}

func TestBotAuthQRCodeReportsAPIError(t *testing.T) {
	client, _ := stubAPI(t, 400, `{"title":"Bad Request","detail":"state is expired","trace_id":"tr"}`)
	img, err := client.BotAuth.QRCode(context.Background(), "st")
	apiErr, ok := verifyme.AsError(err)
	if img != nil || !ok || !apiErr.IsStatus(400) || apiErr.Message != "state is expired" {
		t.Fatalf("got %q, %v; want the API's 400", img, err)
	}
}
