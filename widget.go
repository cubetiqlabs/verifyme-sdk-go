package verifyme

import (
	"context"
	"net/http"
)

// WidgetService manages hosted Verifyme widget sessions and proof redemption.
type WidgetService struct {
	http *transport
}

// CreateSession opens a new hosted widget session via POST /api/v1/widget/sessions.
func (w *WidgetService) CreateSession(ctx context.Context, input CreateWidgetSessionInput) (*WidgetSession, error) {
	target, err := requireNonEmpty(input.Target, "target")
	if err != nil {
		return nil, err
	}
	origin, err := requireNonEmpty(input.Origin, "origin")
	if err != nil {
		return nil, err
	}
	if len(input.ClientReference) > 128 {
		return nil, newClientError("client_reference must be at most 128 ASCII characters", ErrInvalidInput)
	}
	for i := 0; i < len(input.ClientReference); i++ {
		if input.ClientReference[i] > 127 {
			return nil, newClientError("client_reference must contain only ASCII characters", ErrInvalidInput)
		}
	}

	input.Target = target
	input.Origin = origin

	var out WidgetSession
	if err := w.http.doJSON(ctx, http.MethodPost, "/api/v1/widget/sessions", input, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Redeem exchanges a widget proof token for a verified session summary via POST /api/v1/widget/redeem.
func (w *WidgetService) Redeem(ctx context.Context, proof string) (*RedeemedWidgetSession, error) {
	cleanProof, err := requireNonEmpty(proof, "proof")
	if err != nil {
		return nil, err
	}

	req := struct {
		Proof string `json:"proof"`
	}{Proof: cleanProof}

	var out RedeemedWidgetSession
	if err := w.http.doJSON(ctx, http.MethodPost, "/api/v1/widget/redeem", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
