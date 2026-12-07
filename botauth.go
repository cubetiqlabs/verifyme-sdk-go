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

	var out BotAuthCreated
	if err := b.http.doJSON(ctx, http.MethodPost, "/api/v1/verify/botauth", input, &out); err != nil {
		return nil, err
	}
	return &out, nil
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
	return &out, nil
}
