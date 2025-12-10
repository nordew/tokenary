package auth

import "errors"

var (
	ErrInvalidToken                 = errors.New("invalid token")
	ErrExpiredToken                 = errors.New("token has expired")
	ErrTokenNotYetValid             = errors.New("token not yet valid")
	ErrInvalidSignature             = errors.New("invalid token signature")
	ErrMissingToken                 = errors.New("missing authorization token")
	ErrInvalidTokenFormat           = errors.New("invalid token format")
	ErrTokenRevoked                 = errors.New("token has been revoked")
	ErrInvalidClaims                = errors.New("invalid token claims")
	ErrWeakSecret                   = errors.New("secret key is too weak (minimum 32 bytes)")
	ErrMissingRSAKeys               = errors.New("RSA keys required for RSA signing methods")
	ErrMissingECDSAKeys             = errors.New("ECDSA keys required for ECDSA signing methods")
	ErrMissingSecretKey             = errors.New("secret key required for HMAC signing methods")
	ErrInvalidSigningMethod         = errors.New("invalid signing method")
	ErrInvalidTokenType             = errors.New("invalid token type")
	ErrRevocationStoreNotConfigured = errors.New("revocation store not configured")
)
