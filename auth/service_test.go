package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type mockRevocationStore struct {
	mu      sync.RWMutex
	revoked map[string]time.Time
}

func newMockRevocationStore() *mockRevocationStore {
	return &mockRevocationStore{
		revoked: make(map[string]time.Time),
	}
}

func (m *mockRevocationStore) Revoke(_ context.Context, tokenID string, expiry time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[tokenID] = expiry
	return nil
}

func (m *mockRevocationStore) IsRevoked(_ context.Context, tokenID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.revoked[tokenID]
	return ok, nil
}

func validSecret() []byte {
	return []byte("this-is-a-valid-secret-key-32-bytes!")
}

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		opts    []Option
		wantErr error
	}{
		{
			name:    "valid HMAC config",
			opts:    []Option{WithSecretKey(validSecret())},
			wantErr: nil,
		},
		{
			name:    "missing secret key for HMAC",
			opts:    []Option{},
			wantErr: ErrMissingSecretKey,
		},
		{
			name:    "weak secret key",
			opts:    []Option{WithSecretKey([]byte("short"))},
			wantErr: ErrWeakSecret,
		},
		{
			name: "valid RSA config",
			opts: func() []Option {
				privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)
				return []Option{
					WithSigningMethod(jwt.SigningMethodRS256),
					WithRSAKeys(privateKey, &privateKey.PublicKey),
				}
			}(),
			wantErr: nil,
		},
		{
			name: "missing RSA keys",
			opts: []Option{
				WithSigningMethod(jwt.SigningMethodRS256),
			},
			wantErr: ErrMissingRSAKeys,
		},
		{
			name: "valid ECDSA config",
			opts: func() []Option {
				privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				return []Option{
					WithSigningMethod(jwt.SigningMethodES256),
					WithECDSAKeys(privateKey, &privateKey.PublicKey),
				}
			}(),
			wantErr: nil,
		},
		{
			name: "missing ECDSA keys",
			opts: []Option{
				WithSigningMethod(jwt.SigningMethodES256),
			},
			wantErr: ErrMissingECDSAKeys,
		},
		{
			name: "nil signing method",
			opts: []Option{
				WithSigningMethod(nil),
				WithSecretKey(validSecret()),
			},
			wantErr: ErrInvalidSigningMethod,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.opts...)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestService_GenerateTokenPair(t *testing.T) {
	svc, err := New(WithSecretKey(validSecret()))
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	req := TokenRequest{
		UserID: "user123",
		Email:  "user@example.com",
		Role:   "admin",
		Metadata: map[string]any{
			"department": "engineering",
		},
	}

	pair, err := svc.GenerateTokenPair(req)
	if err != nil {
		t.Fatalf("GenerateTokenPair() error = %v", err)
	}

	if pair.AccessToken == "" {
		t.Error("AccessToken should not be empty")
	}
	if pair.RefreshToken == "" {
		t.Error("RefreshToken should not be empty")
	}
	if pair.AccessToken == pair.RefreshToken {
		t.Error("AccessToken and RefreshToken should be different")
	}
}

func TestService_GenerateAccessToken(t *testing.T) {
	svc, err := New(WithSecretKey(validSecret()))
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, err := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})
	if err != nil {
		t.Fatalf("GenerateAccessToken() error = %v", err)
	}

	if token == "" {
		t.Error("token should not be empty")
	}
}

func TestService_GenerateRefreshToken(t *testing.T) {
	svc, err := New(WithSecretKey(validSecret()))
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, err := svc.GenerateRefreshToken(TokenRequest{UserID: "user123"})
	if err != nil {
		t.Fatalf("GenerateRefreshToken() error = %v", err)
	}

	if token == "" {
		t.Error("token should not be empty")
	}
}

func TestService_ValidateToken(t *testing.T) {
	svc, err := New(
		WithSecretKey(validSecret()),
		WithIssuer("test-issuer"),
		WithAudience("test-audience"),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	req := TokenRequest{
		UserID: "user123",
		Email:  "user@example.com",
		Role:   "admin",
		Metadata: map[string]any{
			"key": "value",
		},
	}

	token, err := svc.GenerateAccessToken(req)
	if err != nil {
		t.Fatalf("GenerateAccessToken() error = %v", err)
	}

	claims, err := svc.ValidateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}

	if claims.UserID != req.UserID {
		t.Errorf("UserID = %v, want %v", claims.UserID, req.UserID)
	}
	if claims.Email != req.Email {
		t.Errorf("Email = %v, want %v", claims.Email, req.Email)
	}
	if claims.Role != req.Role {
		t.Errorf("Role = %v, want %v", claims.Role, req.Role)
	}
	if claims.Issuer != "test-issuer" {
		t.Errorf("Issuer = %v, want test-issuer", claims.Issuer)
	}
}

func TestService_ValidateToken_Expired(t *testing.T) {
	svc, err := New(
		WithSecretKey(validSecret()),
		WithAccessTokenTTL(-time.Hour),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, err := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})
	if err != nil {
		t.Fatalf("GenerateAccessToken() error = %v", err)
	}

	_, err = svc.ValidateToken(context.Background(), token)
	if !errors.Is(err, ErrExpiredToken) {
		t.Errorf("ValidateToken() error = %v, want %v", err, ErrExpiredToken)
	}
}

func TestService_ValidateToken_InvalidSignature(t *testing.T) {
	svc1, _ := New(WithSecretKey(validSecret()))
	svc2, _ := New(WithSecretKey([]byte("different-secret-key-32-bytes!!!")))

	token, _ := svc1.GenerateAccessToken(TokenRequest{UserID: "user123"})

	_, err := svc2.ValidateToken(context.Background(), token)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("ValidateToken() error = %v, want %v", err, ErrInvalidSignature)
	}
}

func TestService_ValidateToken_InvalidToken(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	_, err := svc.ValidateToken(context.Background(), "invalid.token.here")
	if !errors.Is(err, ErrInvalidToken) {
		t.Errorf("ValidateToken() error = %v, want %v", err, ErrInvalidToken)
	}
}

func TestService_ValidateToken_Revoked(t *testing.T) {
	store := newMockRevocationStore()
	svc, err := New(
		WithSecretKey(validSecret()),
		WithRevocationStore(store),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})

	claims, _ := svc.ValidateToken(context.Background(), token)
	store.Revoke(context.Background(), claims.ID, time.Now().Add(time.Hour))

	_, err = svc.ValidateToken(context.Background(), token)
	if !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("ValidateToken() error = %v, want %v", err, ErrTokenRevoked)
	}
}

func TestService_RefreshTokens(t *testing.T) {
	store := newMockRevocationStore()
	svc, err := New(
		WithSecretKey(validSecret()),
		WithRevocationStore(store),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	req := TokenRequest{
		UserID: "user123",
		Email:  "user@example.com",
		Role:   "admin",
	}

	oldPair, _ := svc.GenerateTokenPair(req)

	newPair, err := svc.RefreshTokens(context.Background(), oldPair.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshTokens() error = %v", err)
	}

	if newPair.AccessToken == oldPair.AccessToken {
		t.Error("new AccessToken should be different from old")
	}
	if newPair.RefreshToken == oldPair.RefreshToken {
		t.Error("new RefreshToken should be different from old")
	}

	// Old refresh token should be revoked
	_, err = svc.ValidateToken(context.Background(), oldPair.RefreshToken)
	if !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("old refresh token should be revoked, got error: %v", err)
	}
}

func TestService_RevokeToken(t *testing.T) {
	store := newMockRevocationStore()
	svc, err := New(
		WithSecretKey(validSecret()),
		WithRevocationStore(store),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})

	err = svc.RevokeToken(context.Background(), token)
	if err != nil {
		t.Fatalf("RevokeToken() error = %v", err)
	}

	_, err = svc.ValidateToken(context.Background(), token)
	if !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("token should be revoked, got error: %v", err)
	}
}

func TestService_RevokeToken_NoStore(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})

	err := svc.RevokeToken(context.Background(), token)
	if !errors.Is(err, ErrRevocationStoreNotConfigured) {
		t.Errorf("RevokeToken() error = %v, want %v", err, ErrRevocationStoreNotConfigured)
	}
}

func TestService_RevokeToken_AlreadyRevoked(t *testing.T) {
	store := newMockRevocationStore()
	svc, _ := New(
		WithSecretKey(validSecret()),
		WithRevocationStore(store),
	)

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})

	_ = svc.RevokeToken(context.Background(), token)
	err := svc.RevokeToken(context.Background(), token)

	if err != nil {
		t.Errorf("RevokeToken() on already revoked token should return nil, got: %v", err)
	}
}

func TestExtractTokenFromHeader(t *testing.T) {
	tests := []struct {
		name       string
		authHeader string
		want       string
		wantErr    error
	}{
		{
			name:       "valid bearer token",
			authHeader: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			want:       "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			wantErr:    nil,
		},
		{
			name:       "lowercase bearer",
			authHeader: "bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			want:       "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			wantErr:    nil,
		},
		{
			name:       "empty header",
			authHeader: "",
			want:       "",
			wantErr:    ErrMissingToken,
		},
		{
			name:       "missing bearer prefix",
			authHeader: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			want:       "",
			wantErr:    ErrInvalidTokenFormat,
		},
		{
			name:       "wrong prefix",
			authHeader: "Basic dXNlcjpwYXNz",
			want:       "",
			wantErr:    ErrInvalidTokenFormat,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExtractTokenFromHeader(tt.authHeader)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("ExtractTokenFromHeader() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("ExtractTokenFromHeader() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestService_RSASigning(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	svc, err := New(
		WithSigningMethod(jwt.SigningMethodRS256),
		WithRSAKeys(privateKey, &privateKey.PublicKey),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, err := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})
	if err != nil {
		t.Fatalf("GenerateAccessToken() error = %v", err)
	}

	claims, err := svc.ValidateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}

	if claims.UserID != "user123" {
		t.Errorf("UserID = %v, want user123", claims.UserID)
	}
}

func TestService_ECDSASigning(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA key: %v", err)
	}

	svc, err := New(
		WithSigningMethod(jwt.SigningMethodES256),
		WithECDSAKeys(privateKey, &privateKey.PublicKey),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, err := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})
	if err != nil {
		t.Fatalf("GenerateAccessToken() error = %v", err)
	}

	claims, err := svc.ValidateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}

	if claims.UserID != "user123" {
		t.Errorf("UserID = %v, want user123", claims.UserID)
	}
}

func TestService_CustomTTL(t *testing.T) {
	accessTTL := 5 * time.Minute
	refreshTTL := 24 * time.Hour

	svc, err := New(
		WithSecretKey(validSecret()),
		WithAccessTokenTTL(accessTTL),
		WithRefreshTokenTTL(refreshTTL),
	)
	if err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})
	claims, _ := svc.ValidateToken(context.Background(), token)

	expectedExpiry := time.Now().Add(accessTTL)
	actualExpiry := claims.ExpiresAt.Time

	if actualExpiry.Sub(expectedExpiry) > time.Second {
		t.Errorf("token expiry = %v, expected around %v", actualExpiry, expectedExpiry)
	}
}
