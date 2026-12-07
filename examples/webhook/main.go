package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

func main() {
	secret := os.Getenv("VERIFYME_WEBHOOK_SECRET")
	if secret == "" {
		log.Fatal("VERIFYME_WEBHOOK_SECRET is required")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /webhooks/verifyme", func(w http.ResponseWriter, r *http.Request) {
		raw, err := verifyme.VerifyHTTPRequest(r, secret, nil)
		if err != nil {
			http.Error(w, "invalid webhook signature", http.StatusUnauthorized)
			return
		}

		var event verifyme.WidgetCallbackEvent
		if err := json.Unmarshal(raw, &event); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}

		log.Printf("Verified webhook: event=%s session=%s target=%s mode=%s",
			event.Event, event.SessionID, event.Target, event.Mode)
		w.WriteHeader(http.StatusOK)
	})

	log.Println("Listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
