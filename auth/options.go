package auth

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Config struct {
	signingMethod        jwt.SigningMethod
	accessTokenTTL       time.Duration
	refreshTokenTTL      time.Duration
	issuer               string
	audience             []string
	secretKey            []byte
	privateKey           any
	publicKey            any
	minSecretLength      int
	tokenRevocationStore TokenRevocationStore
}

type Option func(*Config)

func defaultConfig() *Config {
	return &Config{
		signingMethod:   jwt.SigningMethodHS256,
		accessTokenTTL:  15 * time.Minute,
		refreshTokenTTL: 7 * 24 * time.Hour,
		minSecretLength: 32,
	}
}

func WithSigningMethod(method jwt.SigningMethod) Option {
	return func(c *Config) {
		c.signingMethod = method
	}
}

func WithAccessTokenTTL(ttl time.Duration) Option {
	return func(c *Config) {
		c.accessTokenTTL = ttl
	}
}

func WithRefreshTokenTTL(ttl time.Duration) Option {
	return func(c *Config) {
		c.refreshTokenTTL = ttl
	}
}

func WithIssuer(issuer string) Option {
	return func(c *Config) {
		c.issuer = issuer
	}
}

func WithAudience(audience ...string) Option {
	return func(c *Config) {
		c.audience = audience
	}
}

func WithSecretKey(secret []byte) Option {
	return func(c *Config) {
		c.secretKey = secret
	}
}

func WithRSAKeys(privateKey, publicKey any) Option {
	return func(c *Config) {
		c.privateKey = privateKey
		c.publicKey = publicKey
	}
}

func WithECDSAKeys(privateKey, publicKey any) Option {
	return func(c *Config) {
		c.privateKey = privateKey
		c.publicKey = publicKey
	}
}

func WithMinSecretLength(length int) Option {
	return func(c *Config) {
		c.minSecretLength = length
	}
}

func WithRevocationStore(store TokenRevocationStore) Option {
	return func(c *Config) {
		c.tokenRevocationStore = store
	}
}
