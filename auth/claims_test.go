package auth

import (
	"testing"
)

func TestTokenPair_ToMap_SnakeCase(t *testing.T) {
	pair := TokenPair{
		AccessToken:  "access123",
		RefreshToken: "refresh456",
	}

	result := pair.ToMap(SnakeCase)

	if result["access_token"] != "access123" {
		t.Errorf("access_token = %v, want access123", result["access_token"])
	}
	if result["refresh_token"] != "refresh456" {
		t.Errorf("refresh_token = %v, want refresh456", result["refresh_token"])
	}
	if _, ok := result["accessToken"]; ok {
		t.Error("should not have camelCase keys")
	}
}

func TestTokenPair_ToMap_CamelCase(t *testing.T) {
	pair := TokenPair{
		AccessToken:  "access123",
		RefreshToken: "refresh456",
	}

	result := pair.ToMap(CamelCase)

	if result["accessToken"] != "access123" {
		t.Errorf("accessToken = %v, want access123", result["accessToken"])
	}
	if result["refreshToken"] != "refresh456" {
		t.Errorf("refreshToken = %v, want refresh456", result["refreshToken"])
	}
	if _, ok := result["access_token"]; ok {
		t.Error("should not have snake_case keys")
	}
}

func TestTokenType_Constants(t *testing.T) {
	if AccessToken != "access" {
		t.Errorf("AccessToken = %v, want access", AccessToken)
	}
	if RefreshToken != "refresh" {
		t.Errorf("RefreshToken = %v, want refresh", RefreshToken)
	}
}

func TestJSONNaming_Constants(t *testing.T) {
	if SnakeCase != 0 {
		t.Errorf("SnakeCase = %v, want 0", SnakeCase)
	}
	if CamelCase != 1 {
		t.Errorf("CamelCase = %v, want 1", CamelCase)
	}
}
