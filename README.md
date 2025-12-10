# Tokenary

A production-ready JWT authentication library for Go with support for multiple signing algorithms, token revocation, and HTTP middleware.

## Features

- **Multiple Signing Algorithms**: HMAC (HS256, HS384, HS512), RSA (RS256, RS384, RS512, PS256, PS384, PS512), ECDSA (ES256, ES384, ES512)
- **Token Pair Management**: Generate and refresh access/refresh token pairs
- **Token Revocation**: Pluggable revocation store interface for blacklisting tokens
- **HTTP Middleware**: Ready-to-use middleware with customizable error handling and token extraction
- **Role-Based Access Control**: Built-in `RequireRole` middleware for authorization
- **Flexible Configuration**: Functional options pattern for clean, extensible setup
- **Zero External Dependencies**: Only depends on `github.com/golang-jwt/jwt/v5`

## Installation

```bash
go get github.com/nordew/tokenary
```

## Quick Start

```go
package main

import (
    "encoding/json"
    "log"
    "net/http"

    "github.com/nordew/tokenary/auth"
)

func main() {
    // Create the auth service
    svc, err := auth.New(
        auth.WithSecretKey([]byte("your-super-secret-key-min-32-bytes!")),
        auth.WithIssuer("my-app"),
    )
    if err != nil {
        log.Fatal(err)
    }

    mux := http.NewServeMux()

    // Login endpoint
    mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
        // Validate credentials...

        tokens, _ := svc.GenerateTokenPair(auth.TokenRequest{
            UserID: "user-123",
            Email:  "user@example.com",
            Role:   "admin",
        })

        json.NewEncoder(w).Encode(tokens.ToMap(auth.CamelCase))
    })

    // Protected endpoint
    mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
        claims, _ := auth.ClaimsFromContext(r.Context())
        json.NewEncoder(w).Encode(map[string]string{
            "user_id": claims.UserID,
            "email":   claims.Email,
        })
    })

    // Apply middleware
    handler := svc.Middleware(
        auth.WithSkipPaths("/login"),
    )(mux)

    log.Fatal(http.ListenAndServe(":8080", handler))
}
```

## Configuration Options

### Service Options

| Option | Description | Default |
|--------|-------------|---------|
| `WithSecretKey([]byte)` | HMAC secret key (min 32 bytes) | Required for HMAC |
| `WithSigningMethod(jwt.SigningMethod)` | JWT signing algorithm | `HS256` |
| `WithAccessTokenTTL(time.Duration)` | Access token lifetime | `15 minutes` |
| `WithRefreshTokenTTL(time.Duration)` | Refresh token lifetime | `7 days` |
| `WithIssuer(string)` | Token issuer claim | `""` |
| `WithAudience(...string)` | Token audience claim | `[]` |
| `WithRSAKeys(private, public)` | RSA key pair | Required for RSA |
| `WithECDSAKeys(private, public)` | ECDSA key pair | Required for ECDSA |
| `WithMinSecretLength(int)` | Minimum HMAC secret length | `32` |
| `WithRevocationStore(TokenRevocationStore)` | Token blacklist storage | `nil` |

### Middleware Options

| Option | Description |
|--------|-------------|
| `WithSkipPaths(...string)` | Paths to skip authentication |
| `WithSkipPathChecker(func(string) bool)` | Dynamic path skip function |
| `WithTokenExtractor(func(*http.Request) (string, error))` | Custom token extraction |
| `WithErrorHandler(func(http.ResponseWriter, *http.Request, error))` | Custom error handling |

## Usage Examples

### HMAC Signing (Default)

```go
svc, err := auth.New(
    auth.WithSecretKey([]byte("your-super-secret-key-min-32-bytes!")),
)
```

### RSA Signing

```go
privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)

svc, err := auth.New(
    auth.WithSigningMethod(jwt.SigningMethodRS256),
    auth.WithRSAKeys(privateKey, &privateKey.PublicKey),
)
```

### ECDSA Signing

```go
privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

svc, err := auth.New(
    auth.WithSigningMethod(jwt.SigningMethodES256),
    auth.WithECDSAKeys(privateKey, &privateKey.PublicKey),
)
```

### Token Generation

```go
// Generate token pair (access + refresh)
pair, err := svc.GenerateTokenPair(auth.TokenRequest{
    UserID:   "user-123",
    Email:    "user@example.com",
    Role:     "admin",
    Metadata: map[string]any{"department": "engineering"},
})

// Access tokens individually
fmt.Println(pair.AccessToken)
fmt.Println(pair.RefreshToken)

// Convert to map for JSON response
jsonMap := pair.ToMap(auth.CamelCase)  // {"accessToken": "...", "refreshToken": "..."}
jsonMap := pair.ToMap(auth.SnakeCase)  // {"access_token": "...", "refresh_token": "..."}
```

### Token Validation

```go
claims, err := svc.ValidateToken(ctx, tokenString)
if err != nil {
    switch {
    case errors.Is(err, auth.ErrExpiredToken):
        // Token has expired
    case errors.Is(err, auth.ErrInvalidToken):
        // Token is malformed
    case errors.Is(err, auth.ErrTokenRevoked):
        // Token has been revoked
    }
}

fmt.Println(claims.UserID, claims.Email, claims.Role)
```

### Token Refresh

```go
newPair, err := svc.RefreshTokens(ctx, refreshToken)
// Old refresh token is automatically revoked (if revocation store configured)
```

### Token Revocation

Implement the `TokenRevocationStore` interface:

```go
type TokenRevocationStore interface {
    Revoke(ctx context.Context, tokenID string, expiry time.Time) error
    IsRevoked(ctx context.Context, tokenID string) (bool, error)
}
```

Example in-memory implementation:

```go
type InMemoryStore struct {
    mu      sync.RWMutex
    revoked map[string]time.Time
}

func (s *InMemoryStore) Revoke(_ context.Context, tokenID string, expiry time.Time) error {
    s.mu.Lock()
    defer s.mu.Unlock()
    s.revoked[tokenID] = expiry
    return nil
}

func (s *InMemoryStore) IsRevoked(_ context.Context, tokenID string) (bool, error) {
    s.mu.RLock()
    defer s.mu.RUnlock()
    _, ok := s.revoked[tokenID]
    return ok, nil
}
```

Usage:

```go
store := NewInMemoryStore()

svc, _ := auth.New(
    auth.WithSecretKey(secretKey),
    auth.WithRevocationStore(store),
)

// Revoke a token (e.g., on logout)
err := svc.RevokeToken(ctx, token)
```

### HTTP Middleware

```go
// Basic usage
handler := svc.Middleware()(mux)

// Skip certain paths
handler := svc.Middleware(
    auth.WithSkipPaths("/health", "/login", "/register"),
)(mux)

// Dynamic path skipping
handler := svc.Middleware(
    auth.WithSkipPathChecker(func(path string) bool {
        return strings.HasPrefix(path, "/public/")
    }),
)(mux)

// Custom error handling
handler := svc.Middleware(
    auth.WithErrorHandler(func(w http.ResponseWriter, r *http.Request, err error) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
    }),
)(mux)

// Custom token extraction (e.g., from cookie or query param)
handler := svc.Middleware(
    auth.WithTokenExtractor(func(r *http.Request) (string, error) {
        if cookie, err := r.Cookie("token"); err == nil {
            return cookie.Value, nil
        }
        return "", auth.ErrMissingToken
    }),
)(mux)
```

### Accessing Claims in Handlers

```go
// Safe extraction (returns ok=false if not found)
claims, ok := auth.ClaimsFromContext(r.Context())
if !ok {
    http.Error(w, "unauthorized", http.StatusUnauthorized)
    return
}

// Panics if claims not found (use after middleware)
claims := auth.MustClaimsFromContext(r.Context())
```

### Role-Based Access Control

```go
// Protect routes by role
adminOnly := auth.RequireRole("admin", "superuser")

mux.Handle("GET /admin/dashboard", svc.Middleware()(
    adminOnly(adminHandler),
))

// Chain with middleware
handler := svc.Middleware()(
    auth.RequireRole("admin")(
        http.HandlerFunc(adminHandler),
    ),
)
```

## Claims Structure

```go
type Claims struct {
    jwt.RegisteredClaims
    UserID   string         `json:"uid,omitempty"`
    Email    string         `json:"email,omitempty"`
    Role     string         `json:"role,omitempty"`
    Metadata map[string]any `json:"meta,omitempty"`
}
```

Access standard JWT claims:

```go
claims.ID         // Unique token ID (jti)
claims.Subject    // User ID (sub)
claims.Issuer     // Token issuer (iss)
claims.Audience   // Token audience (aud)
claims.ExpiresAt  // Expiration time (exp)
claims.IssuedAt   // Issue time (iat)
claims.NotBefore  // Not before time (nbf)
```

## Error Types

| Error | Description |
|-------|-------------|
| `ErrInvalidToken` | Token parsing failed |
| `ErrExpiredToken` | Token has expired |
| `ErrTokenNotYetValid` | Token not yet valid (nbf claim) |
| `ErrInvalidSignature` | Signature verification failed |
| `ErrMissingToken` | No token in Authorization header |
| `ErrInvalidTokenFormat` | Malformed Bearer token |
| `ErrTokenRevoked` | Token has been revoked |
| `ErrInvalidClaims` | Claims extraction failed |
| `ErrWeakSecret` | Secret key below minimum length |
| `ErrMissingRSAKeys` | RSA keys not provided |
| `ErrMissingECDSAKeys` | ECDSA keys not provided |
| `ErrMissingSecretKey` | Secret key not provided for HMAC |
| `ErrInvalidSigningMethod` | Invalid or nil signing method |
| `ErrInvalidTokenType` | Unknown token type |
| `ErrRevocationStoreNotConfigured` | Revocation attempted without store |

## Running Examples

```bash
# Basic HMAC example
go run ./examples/basic

# RSA signing example
go run ./examples/rsa

# Token revocation example
go run ./examples/revocation

# Custom token extractor example
go run ./examples/custom_extractor
```

## Testing

```bash
go test -v ./...
```

## License

MIT License
