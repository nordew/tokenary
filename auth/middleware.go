package auth

import (
	"context"
	"errors"
	"net/http"
)

type contextKey struct{}

var claimsContextKey = contextKey{}

type MiddlewareConfig struct {
	ErrorHandler    func(w http.ResponseWriter, r *http.Request, err error)
	TokenExtractor  func(r *http.Request) (string, error)
	SkipPaths       map[string]bool
	SkipPathChecker func(path string) bool
}

type MiddlewareOption func(*MiddlewareConfig)

func defaultMiddlewareConfig() *MiddlewareConfig {
	return &MiddlewareConfig{
		ErrorHandler:   defaultErrorHandler,
		TokenExtractor: defaultTokenExtractor,
		SkipPaths:      make(map[string]bool),
	}
}

func defaultErrorHandler(w http.ResponseWriter, _ *http.Request, err error) {
	status := http.StatusUnauthorized
	if errors.Is(err, ErrTokenRevoked) {
		status = http.StatusForbidden
	}

	http.Error(w, err.Error(), status)
}

func defaultTokenExtractor(r *http.Request) (string, error) {
	return ExtractTokenFromHeader(r.Header.Get("Authorization"))
}

func WithErrorHandler(handler func(w http.ResponseWriter, r *http.Request, err error)) MiddlewareOption {
	return func(c *MiddlewareConfig) {
		c.ErrorHandler = handler
	}
}

func WithTokenExtractor(extractor func(r *http.Request) (string, error)) MiddlewareOption {
	return func(c *MiddlewareConfig) {
		c.TokenExtractor = extractor
	}
}

func WithSkipPaths(paths ...string) MiddlewareOption {
	return func(c *MiddlewareConfig) {
		for _, p := range paths {
			c.SkipPaths[p] = true
		}
	}
}

func WithSkipPathChecker(checker func(path string) bool) MiddlewareOption {
	return func(c *MiddlewareConfig) {
		c.SkipPathChecker = checker
	}
}

func (s *Service) Middleware(opts ...MiddlewareOption) func(http.Handler) http.Handler {
	cfg := defaultMiddlewareConfig()
	for _, opt := range opts {
		opt(cfg)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.SkipPaths[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}
			if cfg.SkipPathChecker != nil && cfg.SkipPathChecker(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}

			tokenString, err := cfg.TokenExtractor(r)
			if err != nil {
				cfg.ErrorHandler(w, r, err)
				return
			}

			claims, err := s.ValidateToken(r.Context(), tokenString)
			if err != nil {
				cfg.ErrorHandler(w, r, err)
				return
			}

			ctx := context.WithValue(r.Context(), claimsContextKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(claimsContextKey).(*Claims)
	return claims, ok
}

func MustClaimsFromContext(ctx context.Context) *Claims {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		panic("claims not found in context")
	}

	return claims
}

func RequireRole(roles ...string) func(http.Handler) http.Handler {
	roleSet := make(map[string]bool, len(roles))
	for _, role := range roles {
		roleSet[role] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			claims, ok := ClaimsFromContext(req.Context())
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			if !roleSet[claims.Role] {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, req)
		})
	}
}
