package verifyme

import "time"

const (
	// SDKName is the canonical identifier of this Go SDK.
	SDKName = "verifyme-sdk-go"

	// SDKVersion is the current semantic version of this Go SDK.
	SDKVersion = "0.1.0"

	// DefaultUserAgent is sent in the User-Agent header unless overridden via WithUserAgent.
	DefaultUserAgent = SDKName + "/" + SDKVersion

	// DefaultBaseURL is the production Verifyme API endpoint.
	DefaultBaseURL = "https://verifyme.cubis.tech"

	// DefaultTimeout is the default per-request timeout (15 seconds).
	DefaultTimeout = 15 * time.Second

	// DefaultMaxResponseBytes caps API response body reads at 10 MiB to guard against memory exhaustion.
	DefaultMaxResponseBytes int64 = 10 << 20

	// DefaultWebhookTolerance is the default replay-protection window for webhook signatures (5 minutes).
	DefaultWebhookTolerance = 300 * time.Second

	// DefaultMaxWebhookBodyBytes caps HTTP webhook body reads at 1 MiB.
	DefaultMaxWebhookBodyBytes int64 = 1 << 20

	// WebhookSignatureHeader is the HTTP header carrying Verifyme webhook signatures.
	WebhookSignatureHeader = "X-Verifyme-Signature"

	// EnvAPIKey is the environment variable read by NewFromEnv for the API key.
	EnvAPIKey = "VERIFYME_API_KEY"

	// EnvBaseURL is the optional environment variable read by NewFromEnv for the API base URL.
	EnvBaseURL = "VERIFYME_URL"
)
