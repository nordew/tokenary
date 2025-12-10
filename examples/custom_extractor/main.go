package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/nordew/tokenary/auth"
)

func main() {
	svc, err := auth.New(
		auth.WithSecretKey([]byte("your-super-secret-key-min-32-bytes!")),
	)
	if err != nil {
		log.Fatalf("failed to create auth service: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		tokenPair, err := svc.GenerateTokenPair(auth.TokenRequest{
			UserID: "user-custom",
			Email:  "custom@example.com",
			Role:   "user",
		})
		if err != nil {
			http.Error(w, "failed to generate tokens", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenPair.ToMap(auth.CamelCase))
	})

	mux.HandleFunc("GET /protected", func(w http.ResponseWriter, r *http.Request) {
		claims := auth.MustClaimsFromContext(r.Context())

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "Hello from custom extractor!",
			"user_id": claims.UserID,
		})
	})

	// Custom token extractor that checks multiple sources
	customExtractor := func(r *http.Request) (string, error) {
		// Try Authorization header first
		if authHeader := r.Header.Get("Authorization"); authHeader != "" {
			return auth.ExtractTokenFromHeader(authHeader)
		}

		// Try X-Auth-Token header
		if token := r.Header.Get("X-Auth-Token"); token != "" {
			return token, nil
		}

		// Try query parameter
		if token := r.URL.Query().Get("token"); token != "" {
			return token, nil
		}

		// Try cookie
		if cookie, err := r.Cookie("auth_token"); err == nil {
			return cookie.Value, nil
		}

		return "", auth.ErrMissingToken
	}

	middleware := svc.Middleware(
		auth.WithSkipPaths("/login"),
		auth.WithTokenExtractor(customExtractor),
	)

	log.Println("Custom Extractor Example Server starting on :8083")
	log.Fatal(http.ListenAndServe(":8083", middleware(mux)))
}
