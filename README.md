# verifyme-sdk-go

Go server SDK for **Verifyme**, ported from [`cubetiqlabs/verifyme-sdk-node`](https://github.com/cubetiqlabs/verifyme-sdk-node) (`@cubis/verifyme` v0.0.4).

Built for **Go 1.27** with **zero external runtime dependencies** — relying exclusively on the Go standard library for maximum security, minimal supply-chain surface, and high-throughput HTTP/2 performance.

## Highlights

- **Zero External Dependencies**: Pure Go 1.27 standard library (`net/http`, `crypto/hmac`, `crypto/sha256`, `crypto/tls`, `encoding/json`).
- **Complete API Parity**:
  - Verification: `Send`, `Check` (with HTTP 400 non-throwing `CheckResult{Success: false}` semantics), `Status`
  - Hosted Widget: `Widget.CreateSession`, `Widget.Redeem`
  - TOTP: `OTP.Generate`, `OTP.Verify`
  - BotAuth: `BotAuth.Create`, `BotAuth.State`, `BotAuth.QRCode`
  - Webhooks: `SignWebhook`, `VerifyWebhook`, `ParseWebhook[T]`, `ParseWidgetCallbackEvent`, and `VerifyHTTPRequest`
- **Hardened Security**:
  - Enforces TLS 1.2+ on the default transport.
  - Strips `x-api-key` and `Authorization` headers automatically on cross-origin redirects.
  - Validates base URLs strictly (rejects non-HTTP(S) schemes, embedded credentials, and stray query/fragment components).
  - Constant-time HMAC-SHA256 webhook verification (`crypto/hmac.Equal`) with 5-minute replay-window enforcement.
  - Bounded response (`10 MiB` default) and webhook (`1 MiB` default) body reads to prevent memory exhaustion DoS.
- **High Performance & Concurrency**:
  - Thread-safe, immutable `Client` safe to share across goroutines.
  - Pre-tuned `http.Transport` with HTTP/2, connection pooling (`MaxIdleConns: 100`, `MaxIdleConnsPerHost: 32`), and proper body draining for socket reuse.
- **Structured RFC 9457 Errors**:
  - `*verifyme.Error` exposes `Status`, `Message`, `TraceID` (with `x-request-id` fallback), `RetryAfter`, `Problem`, `Retryable()` (429, 5xx and network failures only), and `errors.Is`/`errors.As` unwrapping.

## Installation

```bash
go get github.com/cubetiqlabs/verifyme-sdk-go
```

After extracting locally, run the full test suite with the race detector:

```bash
go test -race -v ./...
```

## Quickstart

```go
package main

import (
	"context"
	"fmt"
	"log"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

func main() {
	ctx := context.Background()

	// Or use verifyme.NewFromEnv() with VERIFYME_API_KEY / VERIFYME_URL
	client, err := verifyme.New("vm_your_api_key")
	if err != nil {
		log.Fatal(err)
	}

	sent, err := client.Send(ctx, verifyme.SendInput{
		Target:   "+85512345678",
		Provider: verifyme.ProviderSMS,
		Length:   6,
		Timeout:  180,
		Client: &verifyme.ClientInfo{
			IP:        "203.0.113.42",
			UserAgent: "MyApp/1.0",
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	result, err := client.Check(ctx, verifyme.CheckInput{
		Token: sent.Token,
		Code:  "123456",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Verified: %v (%s)\n", result.Success, result.Message)
}
```

## Authenticator Codes

`OTP.Verify` checks codes at 30 seconds unless you set `Period`. It must match the `period` in the secret's `otpauth://` URL, so store it with the secret if you use more than one:

```go
// A secret enrolled at 90 seconds.
result, err := client.OTP.Verify(ctx, verifyme.VerifyTotpInput{
	Secret: secret,
	Code:   code,
	Period: 90,
})
```

## Webhook Verification

```go
event, err := verifyme.ParseWidgetCallbackEvent(verifyme.VerifyWebhookInput{
	Payload:   rawBody,
	Signature: r.Header.Get(verifyme.WebhookSignatureHeader),
	Secret:    os.Getenv("VERIFYME_WEBHOOK_SECRET"),
})
if err != nil {
	// errors.Is(err, verifyme.ErrInvalidSignature) or verifyme.ErrInvalidPayload
}
```

For `net/http` handlers, `verifyme.VerifyHTTPRequest(r, secret, nil)` reads a bounded body and verifies `X-Verifyme-Signature` in one call.

## License

MIT
