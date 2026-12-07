package main

import (
	"context"
	"fmt"
	"log"

	verifyme "github.com/cubetiqlabs/verifyme-sdk-go"
)

func main() {
	ctx := context.Background()

	// Reads VERIFYME_API_KEY and optional VERIFYME_URL from the environment.
	client, err := verifyme.NewFromEnv()
	if err != nil {
		log.Fatal(err)
	}

	// 1. Send an OTP challenge, forwarding the end user's IP and User-Agent.
	sent, err := client.Send(ctx, verifyme.SendInput{
		Target:   "+85512345678",
		Provider: verifyme.ProviderSMS,
		Length:   6,
		Timeout:  180,
		Client: &verifyme.ClientInfo{
			IP:        "203.0.113.42",
			UserAgent: "MyApp/2.1",
		},
	})
	if err != nil {
		if apiErr, ok := verifyme.AsError(err); ok && apiErr.Retryable() {
			log.Printf("transient error (retry after %v): %v", apiErr.RetryAfter, apiErr)
		}
		log.Fatal(err)
	}
	fmt.Printf("Challenge sent: token=%s expires=%d trace=%s\n", sent.Token, sent.Exp, sent.TraceID)

	// 2. Check a user-submitted code (HTTP 400 returns Success=false without error).
	result, err := client.Check(ctx, verifyme.CheckInput{
		Token: sent.Token,
		Code:  "123456",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Verification result: success=%v message=%q\n", result.Success, result.Message)

	// 3. Query current verification status.
	status, err := client.Status(ctx, sent.Token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Status: %s (target=%s)\n", status.Status, status.Target)
}
