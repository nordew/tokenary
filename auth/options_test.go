package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig()

	if cfg.signingMethod != jwt.SigningMethodHS256 {
		t.Errorf("signingMethod = %v, want HS256", cfg.signingMethod)
	}
	if cfg.accessTokenTTL != 15*time.Minute {
		t.Errorf("accessTokenTTL = %v, want 15m", cfg.accessTokenTTL)
	}
	if cfg.refreshTokenTTL != 7*24*time.Hour {
		t.Errorf("refreshTokenTTL = %v, want 7d", cfg.refreshTokenTTL)
	}
	if cfg.minSecretLength != 32 {
		t.Errorf("minSecretLength = %v, want 32", cfg.minSecretLength)
	}
}

func TestWithSigningMethod(t *testing.T) {
	cfg := defaultConfig()
	WithSigningMethod(jwt.SigningMethodHS512)(cfg)

	if cfg.signingMethod != jwt.SigningMethodHS512 {
		t.Errorf("signingMethod = %v, want HS512", cfg.signingMethod)
	}
}

func TestWithAccessTokenTTL(t *testing.T) {
	cfg := defaultConfig()
	WithAccessTokenTTL(30 * time.Minute)(cfg)

	if cfg.accessTokenTTL != 30*time.Minute {
		t.Errorf("accessTokenTTL = %v, want 30m", cfg.accessTokenTTL)
	}
}

func TestWithRefreshTokenTTL(t *testing.T) {
	cfg := defaultConfig()
	WithRefreshTokenTTL(14 * 24 * time.Hour)(cfg)

	if cfg.refreshTokenTTL != 14*24*time.Hour {
		t.Errorf("refreshTokenTTL = %v, want 14d", cfg.refreshTokenTTL)
	}
}

func TestWithIssuer(t *testing.T) {
	cfg := defaultConfig()
	WithIssuer("my-app")(cfg)

	if cfg.issuer != "my-app" {
		t.Errorf("issuer = %v, want my-app", cfg.issuer)
	}
}

func TestWithAudience(t *testing.T) {
	cfg := defaultConfig()
	WithAudience("web", "mobile")(cfg)

	if len(cfg.audience) != 2 {
		t.Errorf("audience length = %v, want 2", len(cfg.audience))
	}
	if cfg.audience[0] != "web" {
		t.Errorf("audience[0] = %v, want web", cfg.audience[0])
	}
	if cfg.audience[1] != "mobile" {
		t.Errorf("audience[1] = %v, want mobile", cfg.audience[1])
	}
}

func TestWithSecretKey(t *testing.T) {
	cfg := defaultConfig()
	secret := []byte("my-secret-key")
	WithSecretKey(secret)(cfg)

	if string(cfg.secretKey) != string(secret) {
		t.Errorf("secretKey = %v, want %v", cfg.secretKey, secret)
	}
}

func TestWithRSAKeys(t *testing.T) {
	cfg := defaultConfig()
	privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	WithRSAKeys(privateKey, &privateKey.PublicKey)(cfg)

	if cfg.privateKey != privateKey {
		t.Error("privateKey not set correctly")
	}
	if cfg.publicKey != &privateKey.PublicKey {
		t.Error("publicKey not set correctly")
	}
}

func TestWithECDSAKeys(t *testing.T) {
	cfg := defaultConfig()
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	WithECDSAKeys(privateKey, &privateKey.PublicKey)(cfg)

	if cfg.privateKey != privateKey {
		t.Error("privateKey not set correctly")
	}
	if cfg.publicKey != &privateKey.PublicKey {
		t.Error("publicKey not set correctly")
	}
}

func TestWithMinSecretLength(t *testing.T) {
	cfg := defaultConfig()
	WithMinSecretLength(64)(cfg)

	if cfg.minSecretLength != 64 {
		t.Errorf("minSecretLength = %v, want 64", cfg.minSecretLength)
	}
}

func TestWithRevocationStore(t *testing.T) {
	cfg := defaultConfig()
	store := newMockRevocationStore()
	WithRevocationStore(store)(cfg)

	if cfg.tokenRevocationStore != store {
		t.Error("tokenRevocationStore not set correctly")
	}
}
