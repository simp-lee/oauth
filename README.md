# OAuth (oauth_v2) — Modern OAuth 2.0 Library for Go

[![Go Version](https://img.shields.io/badge/go-%3E%3D1.23-blue.svg)](https://golang.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/simp-lee/oauth)](https://goreportcard.com/report/github.com/simp-lee/oauth)

Clean, idiomatic OAuth 2.0 for Go. Inspired by [goth](https://github.com/markbates/goth), with explicit error types, simple APIs, safe defaults, and optional token encryption.

## Features

- Simple API: BeginAuth → CompleteAuth, minimal boilerplate
- Secure defaults: state validation (CSRF), strict provider registration, sane timeouts
- Token encryption: AES‑256‑GCM for access/refresh tokens (optional)
- Pluggable storage: in‑memory (default) and Redis; easy to add custom stores
- Provider registry: blank‑import to auto‑register built‑ins; add your own providers
- Test‑backed: comprehensive unit tests and helpers

## Quick Start

### Install

```bash
go get github.com/simp-lee/oauth
```

### Minimal example (WeChat QR login)

```go
package main

import (
    "encoding/json"
    "log"
    "net/http"

    "github.com/simp-lee/oauth"
    _ "github.com/simp-lee/oauth/providers/wechat" // register WeChat provider
)

func main() {
    // BaseURL must be your app's public base URL
    cfg := oauth.DefaultConfig("http://localhost:8080")
    cfg.AddProvider("wechat", "your-app-id", "your-app-secret", "snsapi_login")

    svc, err := oauth.NewService(cfg)
    if err != nil { log.Fatal(err) }
    defer svc.Close()

    http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
        url, err := svc.BeginAuth(r.Context(), "wechat")
        if err != nil { http.Error(w, err.Error(), 500); return }
        http.Redirect(w, r, url, http.StatusFound)
    })

    // Default callback path is /auth/callback; provider suffix is required
    http.HandleFunc("/auth/callback/wechat", func(w http.ResponseWriter, r *http.Request) {
        user, err := svc.CompleteAuth(r.Context(), "wechat", r.URL.Query())
        if err != nil { http.Error(w, err.Error(), 400); return }
        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(user)
    })

    log.Println("listening :8080")
    log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Configuration

```go
type Config struct {
    BaseURL          string                    // required, e.g. https://example.com
    CallbackPath     string                    // default: "/auth/callback"
    Providers        map[string]ProviderConfig // optional; requires provider packages to be imported
    StateTimeout     time.Duration             // default: 10m
    HTTPTimeout      time.Duration             // default: 30s (if HTTPClient is nil)
    HTTPClient       *http.Client              // optional; overrides HTTPTimeout
    EnableEncryption bool                      // optional; enable AES‑GCM for tokens
    EncryptionKey    string                    // required if EnableEncryption is true
}

// Helpers
cfg := oauth.DefaultConfig(baseURL)           // sensible defaults
cfg.AddProvider("wechat", appID, secret, "snsapi_login")
cfg.EnableTokenEncryption("your-32+ byte key")
cfg.SetHTTPTimeout(20 * time.Second)
```

Notes
- If cfg.Providers is not empty, you must blank‑import the concrete provider(s) so they self‑register. Otherwise NewService returns ErrNoProvidersRegistered.
- You can also skip cfg.Providers entirely and register providers programmatically via Service.RegisterProvider.

### ProviderConfig

```go
type ProviderConfig struct {
    Type         string            // provider type (e.g., "wechat"); defaults to map key
    ClientID     string
    ClientSecret string
    Scopes       []string
    AuthURL      string            // optional override
    TokenURL     string            // optional override
    UserInfoURL  string            // optional override
    Extra        map[string]string // provider-specific extras
}
```

## Providers

- WeChat: import _ "github.com/simp-lee/oauth/providers/wechat"
- All built-ins: import _ "github.com/simp-lee/oauth/providers/all"

If you configure a provider in cfg.Providers but forget to import it, NewService fails with ErrNoProvidersRegistered and points out missing imports.

HTTP client: providers that implement an optional interface will inherit Service's shared *http.Client (from cfg.HTTPClient or cfg.HTTPTimeout). The built-in WeChat provider supports this, so your timeout/transport settings apply automatically.

Example: share a custom HTTP client with all providers that support it

```go
// Customize HTTP client once
cfg := oauth.DefaultConfig("https://example.com")
cfg.HTTPClient = &http.Client{ Timeout: 10 * time.Second }

// WeChat will automatically use this client
cfg.AddProvider("wechat", appID, secret, "snsapi_login")
svc, _ := oauth.NewService(cfg)
```

## Session Storage

Default: in-memory store (suitable for dev/tests).

Redis (production-friendly):

```go
import (
    "context"
    "github.com/redis/go-redis/v9"
    "github.com/simp-lee/oauth/sessionstore"
)

rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
store := sessionstore.NewRedis(rdb, context.Background())
svc, err := oauth.NewService(cfg, store)
```

Custom store: implement the exact interface used by the library.

```go
type Store interface {
    Set(key, value string, ttl time.Duration) error
    Get(key string) (value string, exists bool, err error)
    Delete(key string) error
    Close() error
}
```

## Token Encryption

- Opt-in via cfg.EnableTokenEncryption + cfg.EncryptionKey (any length; hashed to 32 bytes internally; 16+ chars recommended).
- Service encrypts tokens in User/Token before returning.
- To use real token values (e.g., call provider APIs), decrypt via helpers.

```go
// Enable
cfg.EnableTokenEncryption("your-strong-secret-key")

// Use
user, _ := svc.CompleteAuth(ctx, "wechat", params)
_ = svc.DecryptUserTokens(user) // now user.AccessToken is plaintext

tok, _ := svc.RefreshToken(ctx, "wechat", user.RefreshToken)
_ = svc.DecryptToken(tok)
```

## API Reference (essentials)

Service

```go
func NewService(cfg *Config, storage ...sessionstore.Store) (*Service, error)
func (s *Service) BeginAuth(ctx context.Context, provider string) (authURL string, err error)
func (s *Service) CompleteAuth(ctx context.Context, provider string, params url.Values) (*User, error)
func (s *Service) RefreshToken(ctx context.Context, provider, refreshToken string) (*Token, error)
func (s *Service) RegisterProvider(alias string, p Provider) error
func (s *Service) GetProvider(name string) (Provider, bool)
func (s *Service) GetProviders() []string
func (s *Service) GetUnregisteredProviders() []string
func (s *Service) IsEncryptionEnabled() bool
func (s *Service) DecryptUserTokens(u *User) error
func (s *Service) DecryptToken(t *Token) error
func (s *Service) Close() error
```

Provider and Session contracts

```go
type Provider interface {
    Name() string
    BeginAuth(ctx context.Context, state string) (Session, error)
    FetchUser(ctx context.Context, s Session) (*User, error)
    RefreshToken(ctx context.Context, refreshToken string) (*Token, error)
    SetCallbackURL(url string)
    UnmarshalSession(data string) (Session, error)
}

type Session interface {
    GetAuthURL() (string, error)
    Authorize(ctx context.Context, provider Provider, params url.Values) (string, error)
    Marshal() string
}
```

User and Token

```go
type User struct {
    Provider, UserID, Email, Name, FirstName, LastName, NickName, AvatarURL, Location string
    AccessToken, RefreshToken string
    ExpiresAt *time.Time
    RawData   map[string]any
}

type Token struct {
    AccessToken, RefreshToken, TokenType, Scope string
    ExpiresIn int
    ExpiresAt *time.Time
}
```

## Errors

```go
var (
    ErrProviderNotFound      = errors.New("oauth: provider not found")
    ErrMissingState          = errors.New("oauth: missing state parameter")
    ErrInvalidState          = errors.New("oauth: invalid or expired state")
    ErrProviderMismatch      = errors.New("oauth: provider mismatch")
    ErrSessionNotFound       = errors.New("oauth: session not found or expired")
    ErrInvalidToken          = errors.New("oauth: invalid or expired token")
    ErrMissingCode           = errors.New("oauth: missing authorization code")
    ErrNoProvidersRegistered = errors.New("oauth: no providers registered from config")
    ErrDuplicateProviderName = errors.New("oauth: duplicate provider name")
)

type ConfigError struct { Field, Message string }
type ProviderError struct { Provider, Code, Message string }
```

## Examples

See `examples/` for runnable apps:
- `basic/`: minimal WeChat QR login with in-memory store (runs on :8080)
- `redis-storage/`: use Redis for session storage (production-friendly, runs on :8081)
- `encryption/`: enable token encryption and use decryption helpers (runs on :8082)
- `html-ui/`: complete web UI demo with styled HTML interface, user profile card, and raw JSON display (runs on :8083)

## Security Notes

1) State parameter is validated and expires (StateTimeout).
2) Prefer Redis in distributed setups.
3) Keep EncryptionKey secret and rotate periodically.
4) Always configure correct BaseURL/CallbackPath.
5) Validate provider imports when using cfg.Providers.

## License

[MIT](LICENSE)
