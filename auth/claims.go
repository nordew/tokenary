package auth

import (
	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	jwt.RegisteredClaims
	UserID   string         `json:"uid,omitempty"`
	Email    string         `json:"email,omitempty"`
	Role     string         `json:"role,omitempty"`
	Metadata map[string]any `json:"meta,omitempty"`
}

type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

type JSONNaming int

const (
	SnakeCase JSONNaming = iota
	CamelCase
)

func (t TokenPair) ToMap(naming JSONNaming) map[string]string {
	if naming == CamelCase {
		return map[string]string{
			"accessToken":  t.AccessToken,
			"refreshToken": t.RefreshToken,
		}
	}

	return map[string]string{
		"access_token":  t.AccessToken,
		"refresh_token": t.RefreshToken,
	}
}

type TokenType string

const (
	AccessToken  TokenType = "access"
	RefreshToken TokenType = "refresh"
)

type TokenRequest struct {
	UserID   string
	Email    string
	Role     string
	Metadata map[string]any
}
