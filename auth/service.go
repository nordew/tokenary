package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type TokenRevocationStore interface {
	Revoke(ctx context.Context, tokenID string, expiry time.Time) error
	IsRevoked(ctx context.Context, tokenID string) (bool, error)
}

type Service struct {
	config *Config
}

func New(opts ...Option) (*Service, error) {
	cfg := defaultConfig()
	for _, opt := range opts {
		opt(cfg)
	}

	if err := validateConfig(cfg); err != nil {
		return nil, err
	}

	return &Service{config: cfg}, nil
}

func validateConfig(cfg *Config) error {
	if cfg.signingMethod == nil {
		return ErrInvalidSigningMethod
	}

	switch cfg.signingMethod.(type) {
	case *jwt.SigningMethodHMAC:
		if cfg.secretKey == nil {
			return ErrMissingSecretKey
		}
		if len(cfg.secretKey) < cfg.minSecretLength {
			return ErrWeakSecret
		}
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		if cfg.privateKey == nil || cfg.publicKey == nil {
			return ErrMissingRSAKeys
		}
	case *jwt.SigningMethodECDSA:
		if cfg.privateKey == nil || cfg.publicKey == nil {
			return ErrMissingECDSAKeys
		}
	default:
		return ErrInvalidSigningMethod
	}

	return nil
}

func (s *Service) GenerateTokenPair(req TokenRequest) (*TokenPair, error) {
	accessToken, err := s.generateToken(req, AccessToken)
	if err != nil {
		return nil, err
	}

	refreshToken, err := s.generateToken(req, RefreshToken)
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}

func (s *Service) GenerateAccessToken(req TokenRequest) (string, error) {
	return s.generateToken(req, AccessToken)
}

func (s *Service) GenerateRefreshToken(req TokenRequest) (string, error) {
	return s.generateToken(req, RefreshToken)
}

func (s *Service) generateToken(req TokenRequest, tokenType TokenType) (string, error) {
	now := time.Now()
	tokenID, err := generateTokenID()
	if err != nil {
		return "", err
	}

	var ttl time.Duration
	switch tokenType {
	case AccessToken:
		ttl = s.config.accessTokenTTL
	case RefreshToken:
		ttl = s.config.refreshTokenTTL
	default:
		return "", ErrInvalidTokenType
	}

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        tokenID,
			Subject:   req.UserID,
			Issuer:    s.config.issuer,
			Audience:  s.config.audience,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		UserID:   req.UserID,
		Email:    req.Email,
		Role:     req.Role,
		Metadata: req.Metadata,
	}

	token := jwt.NewWithClaims(s.config.signingMethod, claims)
	token.Header["typ"] = string(tokenType)

	return token.SignedString(s.signingKey())
}

func (s *Service) signingKey() any {
	if s.config.privateKey != nil {
		return s.config.privateKey
	}
	return s.config.secretKey
}

func (s *Service) verificationKey() any {
	if s.config.publicKey != nil {
		return s.config.publicKey
	}
	return s.config.secretKey
}

func (s *Service) ValidateToken(ctx context.Context, tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != s.config.signingMethod.Alg() {
			return nil, ErrInvalidSignature
		}
		return s.verificationKey(), nil
	})
	if err != nil {
		return nil, s.mapJWTError(err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, ErrInvalidClaims
	}

	if s.config.tokenRevocationStore != nil {
		revoked, err := s.config.tokenRevocationStore.IsRevoked(ctx, claims.ID)
		if err != nil {
			return nil, err
		}
		if revoked {
			return nil, ErrTokenRevoked
		}
	}

	return claims, nil
}

func (s *Service) RefreshTokens(ctx context.Context, refreshToken string) (*TokenPair, error) {
	claims, err := s.ValidateToken(ctx, refreshToken)
	if err != nil {
		return nil, err
	}

	if s.config.tokenRevocationStore != nil {
		if err := s.config.tokenRevocationStore.Revoke(ctx, claims.ID, claims.ExpiresAt.Time); err != nil {
			return nil, err
		}
	}

	return s.GenerateTokenPair(TokenRequest{
		UserID:   claims.UserID,
		Email:    claims.Email,
		Role:     claims.Role,
		Metadata: claims.Metadata,
	})
}

func (s *Service) RevokeToken(ctx context.Context, tokenString string) error {
	if s.config.tokenRevocationStore == nil {
		return ErrRevocationStoreNotConfigured
	}

	claims, err := s.ValidateToken(ctx, tokenString)
	if err != nil {
		if errors.Is(err, ErrTokenRevoked) {
			return nil
		}
		return err
	}

	return s.config.tokenRevocationStore.Revoke(ctx, claims.ID, claims.ExpiresAt.Time)
}

func (s *Service) mapJWTError(err error) error {
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return ErrExpiredToken
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return ErrTokenNotYetValid
	case errors.Is(err, jwt.ErrSignatureInvalid):
		return ErrInvalidSignature
	default:
		return ErrInvalidToken
	}
}

func ExtractTokenFromHeader(authHeader string) (string, error) {
	if authHeader == "" {
		return "", ErrMissingToken
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", ErrInvalidTokenFormat
	}

	return parts[1], nil
}

func generateTokenID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
