package verifyme

import (
	"context"
	"net/http"
	"net/url"
)

// BotAuthService manages Telegram Bot and QR-code authentication challenges.
type BotAuthService struct {
	http *transport
}

// Create initiates a new BotAuth challenge via POST /api/v1/verify/botauth.
func (b *BotAuthService) Create(ctx context.Context, input CreateBotAuthInput) (*BotAuthCreated, error) {
	target, err := requireNonEmpty(input.Target, "target")
	if err != nil {
		return nil, err
	}
	input.Target = target
	if input.Type == "" {
		// Sent explicitly: the API documents type as optional but fails without it.
		input.Type = BotAuthTypeTelegramBot
	}

	var out BotAuthCreated
	if err := b.http.doJSON(ctx, http.MethodPost, "/api/v1/verify/botauth", input, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// QRCode downloads the PNG image for a BotAuthTypeQRCode challenge via
// GET /api/v1/verify/botauth/genqr/{state}. BotAuthCreated.QRLink points at the same image
// but needs the API key, so serve these bytes to the browser instead of the link.
func (b *BotAuthService) QRCode(ctx context.Context, state string) ([]byte, error) {
	cleanState, err := requireNonEmpty(state, "state")
	if err != nil {
		return nil, err
	}

	path := "/api/v1/verify/botauth/genqr/" + url.PathEscape(cleanState)
	_, image, err := b.http.do(ctx, http.MethodGet, path, "image/png", nil)
	return image, err
}

// State retrieves the current BotAuth challenge status via GET /api/v1/verify/botauth/{state}.
func (b *BotAuthService) State(ctx context.Context, state string) (*BotAuthState, error) {
	cleanState, err := requireNonEmpty(state, "state")
	if err != nil {
		return nil, err
	}

	var out BotAuthState
	path := "/api/v1/verify/botauth/" + url.PathEscape(cleanState)
	if err := b.http.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	if string(out.Data) == "null" {
		out.Data = nil
	}
	return &out, nil
}
