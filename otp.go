package verifyme

import (
	"context"
	"net/http"
)

// defaultTotpPeriod is the code period in seconds that the API documents as its default.
const defaultTotpPeriod = 30

// OTPService manages TOTP secret generation and verification.
type OTPService struct {
	http *transport
}

// Generate creates a new TOTP secret and otpauth:// provisioning URL via POST /api/v1/otp/generate.
func (o *OTPService) Generate(ctx context.Context, input GenerateTotpInput) (*GeneratedTotp, error) {
	issuer, err := requireNonEmpty(input.Issuer, "issuer")
	if err != nil {
		return nil, err
	}
	accountName, err := requireNonEmpty(input.AccountName, "account_name")
	if err != nil {
		return nil, err
	}
	input.Issuer = issuer
	input.AccountName = accountName
	if input.Period == 0 {
		// Sent explicitly: the API falls back to 90 seconds, not the 30 that Verify checks by default.
		input.Period = defaultTotpPeriod
	}

	var out GeneratedTotp
	if err := o.http.doJSON(ctx, http.MethodPost, "/api/v1/otp/generate", input, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Verify checks a TOTP code against a shared secret via POST /api/v1/otp/verify.
func (o *OTPService) Verify(ctx context.Context, input VerifyTotpInput) (*VerifiedTotp, error) {
	secret, err := requireNonEmpty(input.Secret, "secret")
	if err != nil {
		return nil, err
	}
	code, err := requireNonEmpty(input.Code, "code")
	if err != nil {
		return nil, err
	}
	input.Secret = secret
	input.Code = code

	var out VerifiedTotp
	if err := o.http.doJSON(ctx, http.MethodPost, "/api/v1/otp/verify", input, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
