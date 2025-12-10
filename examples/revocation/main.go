package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/nordew/tokenary/auth"
)

// InMemoryRevocationStore implements auth.TokenRevocationStore
type InMemoryRevocationStore struct {
	mu      sync.RWMutex
	revoked map[string]time.Time
}

func NewInMemoryRevocationStore() *InMemoryRevocationStore {
	store := &InMemoryRevocationStore{
		revoked: make(map[string]time.Time),
	}
	go store.cleanup()
	return store
}

func (s *InMemoryRevocationStore) Revoke(_ context.Context, tokenID string, expiry time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[tokenID] = expiry
	return nil
}

func (s *InMemoryRevocationStore) IsRevoked(_ context.Context, tokenID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.revoked[tokenID]
	return ok, nil
}

func (s *InMemoryRevocationStore) cleanup() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		s.mu.Lock()
		now := time.Now()
		for id, expiry := range s.revoked {
			if expiry.Before(now) {
				delete(s.revoked, id)
			}
		}
		s.mu.Unlock()
	}
}

func main() {
	revocationStore := NewInMemoryRevocationStore()

	svc, err := auth.New(
		auth.WithSecretKey([]byte("your-super-secret-key-min-32-bytes!")),
		auth.WithRevocationStore(revocationStore),
		auth.WithAccessTokenTTL(5*time.Minute),
		auth.WithRefreshTokenTTL(24*time.Hour),
	)
	if err != nil {
		log.Fatalf("failed to create auth service: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) {
		tokenPair, err := svc.GenerateTokenPair(auth.TokenRequest{
			UserID: "user-789",
			Email:  "revoke-user@example.com",
			Role:   "user",
		})
		if err != nil {
			http.Error(w, "failed to generate tokens", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenPair.ToMap(auth.CamelCase))
	})

	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		token, err := auth.ExtractTokenFromHeader(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}

		if err := svc.RevokeToken(r.Context(), token); err != nil {
			http.Error(w, "failed to revoke token", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "logged out successfully"})
	})

	mux.HandleFunc("GET /protected", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "Access granted",
			"user_id": claims.UserID,
		})
	})

	middleware := svc.Middleware(
		auth.WithSkipPaths("/login"),
	)

	log.Println("Revocation Example Server starting on :8082")
	log.Fatal(http.ListenAndServe(":8082", middleware(mux)))
}
