package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestService_Middleware(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	token, _ := svc.GenerateAccessToken(TokenRequest{
		UserID: "user123",
		Email:  "user@example.com",
		Role:   "admin",
	})

	handler := svc.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			t.Error("claims should be in context")
			return
		}
		if claims.UserID != "user123" {
			t.Errorf("UserID = %v, want user123", claims.UserID)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusOK)
	}
}

func TestService_Middleware_MissingToken(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	handler := svc.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusUnauthorized)
	}
}

func TestService_Middleware_InvalidToken(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	handler := svc.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer invalid.token.here")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusUnauthorized)
	}
}

func TestService_Middleware_SkipPaths(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	called := false
	handler := svc.Middleware(
		WithSkipPaths("/health", "/login"),
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusOK)
	}
	if !called {
		t.Error("handler should have been called")
	}
}

func TestService_Middleware_SkipPathChecker(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	handler := svc.Middleware(
		WithSkipPathChecker(func(path string) bool {
			return path == "/public"
		}),
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/public", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusOK)
	}
}

func TestService_Middleware_CustomErrorHandler(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	customHandlerCalled := false
	handler := svc.Middleware(
		WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, _ error) {
			customHandlerCalled = true
			w.WriteHeader(http.StatusTeapot)
		}),
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !customHandlerCalled {
		t.Error("custom error handler should have been called")
	}
	if rec.Code != http.StatusTeapot {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusTeapot)
	}
}

func TestService_Middleware_CustomTokenExtractor(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})

	handler := svc.Middleware(
		WithTokenExtractor(func(r *http.Request) (string, error) {
			return r.URL.Query().Get("token"), nil
		}),
	)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			t.Error("claims should be in context")
			return
		}
		if claims.UserID != "user123" {
			t.Errorf("UserID = %v, want user123", claims.UserID)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected?token="+token, nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusOK)
	}
}

func TestService_Middleware_RevokedToken(t *testing.T) {
	store := newMockRevocationStore()
	svc, _ := New(
		WithSecretKey(validSecret()),
		WithRevocationStore(store),
	)

	token, _ := svc.GenerateAccessToken(TokenRequest{UserID: "user123"})
	_ = svc.RevokeToken(context.Background(), token)

	handler := svc.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusForbidden)
	}
}

func TestClaimsFromContext(t *testing.T) {
	claims := &Claims{UserID: "user123"}
	ctx := context.WithValue(context.Background(), claimsContextKey, claims)

	got, ok := ClaimsFromContext(ctx)
	if !ok {
		t.Error("ClaimsFromContext() ok = false, want true")
	}
	if got.UserID != "user123" {
		t.Errorf("UserID = %v, want user123", got.UserID)
	}
}

func TestClaimsFromContext_NotFound(t *testing.T) {
	_, ok := ClaimsFromContext(context.Background())
	if ok {
		t.Error("ClaimsFromContext() ok = true, want false")
	}
}

func TestMustClaimsFromContext(t *testing.T) {
	claims := &Claims{UserID: "user123"}
	ctx := context.WithValue(context.Background(), claimsContextKey, claims)

	got := MustClaimsFromContext(ctx)
	if got.UserID != "user123" {
		t.Errorf("UserID = %v, want user123", got.UserID)
	}
}

func TestMustClaimsFromContext_Panic(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("MustClaimsFromContext() should panic when claims not found")
		}
	}()

	MustClaimsFromContext(context.Background())
}

func TestRequireRole(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	token, _ := svc.GenerateAccessToken(TokenRequest{
		UserID: "user123",
		Role:   "admin",
	})

	handler := svc.Middleware()(
		RequireRole("admin", "superuser")(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}),
		),
	)

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusOK)
	}
}

func TestRequireRole_Forbidden(t *testing.T) {
	svc, _ := New(WithSecretKey(validSecret()))

	token, _ := svc.GenerateAccessToken(TokenRequest{
		UserID: "user123",
		Role:   "user",
	})

	handler := svc.Middleware()(
		RequireRole("admin")(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}),
		),
	)

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusForbidden)
	}
}

func TestRequireRole_NoClaims(t *testing.T) {
	handler := RequireRole("admin")(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %v, want %v", rec.Code, http.StatusUnauthorized)
	}
}
