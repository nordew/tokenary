package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"github.com/nordew/tokenary/auth"
)

func main() {
	// Generate RSA keys (in production, load from secure storage)
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("failed to generate RSA key: %v", err)
	}

	// Create auth service with RSA signing
	svc, err := auth.New(
		auth.WithSigningMethod(jwt.SigningMethodRS256),
		auth.WithRSAKeys(privateKey, &privateKey.PublicKey),
		auth.WithIssuer("rsa-example"),
	)
	if err != nil {
		log.Fatalf("failed to create auth service: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		tokenPair, err := svc.GenerateTokenPair(auth.TokenRequest{
			UserID: "user-456",
			Email:  "rsa-user@example.com",
			Role:   "user",
		})
		if err != nil {
			http.Error(w, "failed to generate tokens", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenPair.ToMap(auth.SnakeCase))
	})

	mux.HandleFunc("GET /protected", func(w http.ResponseWriter, r *http.Request) {
		claims := auth.MustClaimsFromContext(r.Context())

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "Hello, " + claims.Email,
			"user_id": claims.UserID,
		})
	})

	middleware := svc.Middleware(
		auth.WithSkipPaths("/login"),
	)

	log.Println("RSA Example Server starting on :8081")
	log.Fatal(http.ListenAndServe(":8081", middleware(mux)))
}
