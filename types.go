package verifyme

import "encoding/json"

// Provider identifies a verification delivery channel, or one configured profile on it
// when written as "channel:profile-slug" (e.g. Provider("sms:twilio-primary")).
type Provider string

const (
	ProviderSMS      Provider = "sms"
	ProviderEmail    Provider = "email"
	ProviderTelegram Provider = "telegram"
	ProviderWhatsApp Provider = "whatsapp"
	ProviderVoice    Provider = "voice"

	// ProviderAuto picks the channel from the target.
	ProviderAuto Provider = "auto"

	// ProviderVerifyBot works with legacy API keys only; business keys use ProviderTelegram.
	ProviderVerifyBot Provider = "verifybot"
)

// Method selects how a verification challenge is delivered.
type Method string

const (
	MethodCode Method = "code"
	MethodLink Method = "link"
)

// Status represents the lifecycle state of a verification challenge.
type Status string

const (
	StatusPending  Status = "pending"
	StatusVerified Status = "verified"
	StatusExpired  Status = "expired"
	StatusFailed   Status = "failed"
	StatusSent     Status = "sent"
)

// Mode indicates whether a verification ran in live or test mode.
type Mode string

const (
	ModeLive Mode = "live"
	ModeTest Mode = "test"
)

// BotAuthType selects the BotAuth flow variant.
type BotAuthType string

const (
	BotAuthTypeTelegramBot BotAuthType = "telegram_bot"
	BotAuthTypeQRCode      BotAuthType = "qr_code"
)

// BotAuthStatusValue represents the lifecycle state of a BotAuth session.
type BotAuthStatusValue string

const (
	BotAuthStatusPending  BotAuthStatusValue = "pending"
	BotAuthStatusVerified BotAuthStatusValue = "verified"
	BotAuthStatusExpired  BotAuthStatusValue = "expired"
	BotAuthStatusRejected BotAuthStatusValue = "rejected"
)

// ClientInfo forwards end-user IP and User-Agent details in SendInput so Verifyme's
// firewall, per-IP rate limits, and AI abuse detection evaluate the end user rather than your server.
type ClientInfo struct {
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// SendInput configures POST /api/v1/verify.
type SendInput struct {
	// Target is the destination phone number (E.164), email address, or Telegram chat ID. Required.
	Target string `json:"target"`

	// Provider selects the delivery channel (e.g. ProviderSMS, ProviderEmail).
	Provider Provider `json:"provider,omitempty"`

	// Timeout sets challenge expiration in seconds (10–300, default 60).
	Timeout int `json:"timeout,omitempty"`

	// Length sets OTP code length (4–8, default 4).
	Length int `json:"length,omitempty"`

	// Template overrides the message template using the {{code}} placeholder.
	Template string `json:"template,omitempty"`

	// TemplateID selects a saved Verifyme template by ID or slug.
	TemplateID string `json:"template_id,omitempty"`

	// Callback is accepted by the API but never called.
	//
	// Deprecated: use a widget session's CallbackURL, or poll Client.Status.
	Callback string `json:"callback,omitempty"`

	// Locale sets the preferred language/locale code.
	Locale string `json:"locale,omitempty"`

	// Method selects MethodCode (default) or MethodLink (magic link).
	Method Method `json:"method,omitempty"`

	// LinkURL is the base URL used when Method is MethodLink; Verifyme appends
	// verifyme_token and verifyme_code query parameters.
	LinkURL string `json:"link_url,omitempty"`

	// Origin is used for Email deliveries to set the OTP-Token header.
	Origin string `json:"origin,omitempty"`

	// Code supplies a custom verification code (4–12 alphanumeric characters).
	Code string `json:"code,omitempty"`

	// SendOnly delivers the supplied Code without server-side verification tracking (closes as "sent").
	SendOnly bool `json:"send_only,omitempty"`

	// Client forwards end-user IP and User-Agent metadata for firewall and abuse detection.
	Client *ClientInfo `json:"client,omitempty"`
}

// Sent is returned by POST /api/v1/verify.
type Sent struct {
	Token   string `json:"token"`
	Exp     int64  `json:"exp"`
	TraceID string `json:"trace_id"`
}

// CheckInput configures POST /api/v1/verify/check.
type CheckInput struct {
	Token string `json:"token"`
	Code  string `json:"code"`
}

// CheckResult is returned by POST /api/v1/verify/check.
type CheckResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Token   string `json:"token,omitempty"`
	TraceID string `json:"trace_id,omitempty"`
}

// VerificationStatus is returned by GET /api/v1/verify/{token}.
type VerificationStatus struct {
	Status    Status `json:"status"`
	Target    string `json:"target"`
	CreatedAt int64  `json:"created_at"`
}

// CreateWidgetSessionInput configures POST /api/v1/widget/sessions.
type CreateWidgetSessionInput struct {
	// Target is the destination phone number or email. Required.
	Target string `json:"target"`

	// Origin is the exact web origin framing the widget (e.g. "https://app.example.com")
	// or "native" for mobile WebView integrations. Required.
	Origin string `json:"origin"`

	Provider        Provider `json:"provider,omitempty"`
	Length          int      `json:"length,omitempty"`
	Timeout         int      `json:"timeout,omitempty"`
	Template        string   `json:"template,omitempty"`
	CallbackURL     string   `json:"callback_url,omitempty"`
	ClientReference string   `json:"client_reference,omitempty"`
}

// WidgetSession is returned by POST /api/v1/widget/sessions.
type WidgetSession struct {
	SessionID   string `json:"session_id"`
	WidgetToken string `json:"widget_token"`
	ExpiresAt   int64  `json:"expires_at"`
	TraceID     string `json:"trace_id"`
}

// RedeemedWidgetSession is returned by POST /api/v1/widget/redeem.
type RedeemedWidgetSession struct {
	Verified        bool   `json:"verified"`
	SessionID       string `json:"session_id"`
	VerificationID  string `json:"verification_id"`
	Target          string `json:"target"`
	ClientReference string `json:"client_reference,omitempty"`
	Mode            Mode   `json:"mode"`
	VerifiedAt      int64  `json:"verified_at"`
}

// GenerateTotpInput configures POST /api/v1/otp/generate.
type GenerateTotpInput struct {
	Issuer      string `json:"issuer"`
	AccountName string `json:"account_name"`

	// Secret optionally supplies the raw key, which the API Base32-encodes into
	// GeneratedTotp.Secret. Leave it empty to have one generated.
	Secret     string `json:"secret,omitempty"`
	SecretSize int    `json:"secret_size,omitempty"`

	// Period is the code lifetime in seconds. Defaults to 30. With any other value,
	// pass the same one in VerifyTotpInput.Period.
	Period int `json:"period,omitempty"`

	// Digits is the code length (6 or 8). Defaults to 6, the only length
	// OTPService.Verify accepts.
	Digits int `json:"digits,omitempty"`
}

// GeneratedTotp is returned by POST /api/v1/otp/generate.
type GeneratedTotp struct {
	Secret string `json:"secret"`
	URL    string `json:"url"`
}

// VerifyTotpInput configures POST /api/v1/otp/verify.
type VerifyTotpInput struct {
	Secret string `json:"secret"`

	// Code is the 6-digit code from the authenticator app.
	Code string `json:"code"`

	// Period is how many seconds each code lasts, at least 1. Defaults to 30. Set it when
	// the secret was generated with another period: use the one in its otpauth:// URL.
	Period int `json:"period,omitempty"`
}

// VerifiedTotp is returned by POST /api/v1/otp/verify.
type VerifiedTotp struct {
	Valid bool `json:"valid"`
}

// CreateBotAuthInput configures POST /api/v1/verify/botauth.
type CreateBotAuthInput struct {
	// Target is the phone number signing in. Required.
	Target string `json:"target"`

	// Type defaults to BotAuthTypeTelegramBot.
	Type BotAuthType `json:"type,omitempty"`
}

// BotAuthCreated is returned by POST /api/v1/verify/botauth.
type BotAuthCreated struct {
	State  string `json:"state"`
	Exp    int64  `json:"exp"`
	Link   string `json:"link,omitempty"`
	QRLink string `json:"qr_link,omitempty"`
}

// BotAuthState is returned by GET /api/v1/verify/botauth/{state}.
type BotAuthState struct {
	Target string             `json:"target"`
	Status BotAuthStatusValue `json:"status"`
	// Data holds the user's details once Status is verified, and is nil until then.
	Data json.RawMessage `json:"data,omitempty"`
}

// EventVerificationSucceeded is the canonical webhook event name for completed widget verifications.
const EventVerificationSucceeded = "verification.succeeded"

// WidgetCallbackEvent represents the signed JSON payload delivered to widget callback webhooks.
type WidgetCallbackEvent struct {
	Event           string `json:"event"`
	SessionID       string `json:"session_id"`
	VerificationID  string `json:"verification_id"`
	BusinessID      string `json:"business_id"`
	Mode            Mode   `json:"mode"`
	Target          string `json:"target"`
	ClientReference string `json:"client_reference,omitempty"`
	VerifiedAt      string `json:"verified_at"`
}
