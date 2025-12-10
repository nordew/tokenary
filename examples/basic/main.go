package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/nordew/tokenary/auth"
)

func main() {
	// Create auth service with HMAC signing
	svc, err := auth.New(
		auth.WithSecretKey([]byte("your-super-secret-key-min-32-bytes!")),
		auth.WithIssuer("my-application"),
		auth.WithAudience("web-clients"),
	)
	if err != nil {
		log.Fatalf("failed to create auth service: %v", err)
	}

	mux := http.NewServeMux()

	// Public endpoint - login
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		// In real app, validate credentials here
		userID := "user-123"
		email := "user@example.com"
		role := "admin"

		tokenPair, err := svc.GenerateTokenPair(auth.TokenRequest{
			UserID: userID,
			Email:  email,
			Role:   role,
			Metadata: map[string]any{
				"department": "engineering",
			},
		})
		if err != nil {
			http.Error(w, "failed to generate tokens", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenPair.ToMap(auth.CamelCase))
	})

	// Public endpoint - refresh tokens
	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) {
		refreshToken, err := auth.ExtractTokenFromHeader(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}

		newPair, err := svc.RefreshTokens(r.Context(), refreshToken)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(newPair.ToMap(auth.CamelCase))
	})

	// Protected endpoint
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"user_id": claims.UserID,
			"email":   claims.Email,
			"role":    claims.Role,
		})
	})

	// Admin-only endpoint
	mux.HandleFunc("GET /admin/users", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "admin access granted"})
	})

	// Apply middleware
	middleware := svc.Middleware(
		auth.WithSkipPaths("/login", "/refresh"),
	)

	// Wrap admin routes with role check
	adminHandler := auth.RequireRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "admin access granted"})
	}))
	mux.Handle("GET /admin/dashboard", middleware(adminHandler))

	// Apply auth middleware to all routes
	handler := middleware(mux)

	log.Println("Server starting on :8080")
	log.Fatal(http.ListenAndServe(":8080", handler))
}
