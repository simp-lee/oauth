# OAuth — Modern, Security‑Focused OAuth 2.0 for Go

Clean API, secure defaults, minimal boilerplate. Built on `golang.org/x/oauth2` and `github.com/coreos/go-oidc/v3`.

## Features

* **Flow**: `BeginAuth` → `CompleteAuth` → (optional) `GetTokenSource` with auto re‑encryption
* **Security**: State TTL, PKCE, OIDC nonce, AES‑256‑GCM encryption (`enc:v1:` prefix), strict mode
* **Providers**: Google, GitHub, WeChat (H5/Web), Generic OIDC with auto-discovery
* **Storage**: Memory (dev) / Redis (prod) / custom session store interface
* **Flexibility**: Multiple instances, custom endpoints, configurable sensitive fields, graceful error handling

## Installation

```bash
go get github.com/simp-lee/oauth
```

## Quick Start

```go
package main

import (
    "context"
    "encoding/json"
    "log"
    "net/http"

    "github.com/simp-lee/oauth"
    "github.com/simp-lee/oauth/providers"
)

func main() {
    // Configure service with security features
    svc, err := oauth.NewService(&oauth.Config{
        BaseURL:       "http://localhost:8080",
        EnablePKCE:    true,
        EncryptionKey: "your-32-byte-encryption-key-here!",
    })
    if err != nil {
        log.Fatal(err)
    }
    defer svc.Close()

    // Register GitHub provider
    github, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
        Type:         "github",
        ClientID:     "your-github-client-id",
        ClientSecret: "your-github-client-secret",
    })
    if err != nil {
        log.Fatal(err)
    }
    svc.RegisterProvider(github)

    // Start OAuth flow
    http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
        url, err := svc.BeginAuth(r.Context(), "github")
        if err != nil {
            http.Error(w, err.Error(), 500)
            return
        }
        http.Redirect(w, r, url, http.StatusFound)
    })

    // Handle callback (auto-generated as /auth/callback/github)
    http.HandleFunc("/auth/callback/github", func(w http.ResponseWriter, r *http.Request) {
        user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
        if err != nil {
            http.Error(w, err.Error(), 400)
            return
        }
        json.NewEncoder(w).Encode(user)
    })

    log.Println("Server: http://localhost:8080/login")
    log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Core API

### Global Configuration
Functions for configuring sensitive field encryption behavior.

```go
SetSensitiveExtraFields(fields []string)  // Configure sensitive extra fields
GetSensitiveExtraFields() []string        // Get current sensitive fields list
```

### Service
Central OAuth manager handling providers, security, and encryption.

```go
BeginAuth(ctx, providerName) (authURL string, error)
CompleteAuth(ctx, params url.Values) (*User, error)
GetTokenSource(ctx, providerName, token) (oauth2.TokenSource, error)
RegisterProvider(Provider) error
GetProvider(name) (Provider, bool, error)
ListProviders() []string
Close() error
```

### Provider Interface
OAuth2 provider with built-in implementations for Google, GitHub, WeChat, and OIDC.

```go
Name() string
OAuth2Config() *oauth2.Config
AuthCodeURL(state string, opts...) string
TokenSource(ctx, token) oauth2.TokenSource
FetchUser(ctx, token) (*User, error)
OIDCProvider() *oidc.Provider                        // nil if not OIDC
ValidateIDToken(ctx, idToken) (*oidc.IDToken, error) // OIDC only
```

### User Object
Standardized user profile with encrypted sensitive fields.

```go
type User struct {
    // Provider information
    Provider string // Provider name
    UserID   string // Provider user ID
    Email    string // Email address

    // User profile
    Name      string // Display name
    FirstName string // First name
    LastName  string // Last name
    NickName  string // Nickname
    AvatarURL string // Profile picture URL
    Location  string // User location

    // OAuth2 token information
    Token *oauth2.Token // OAuth2 tokens (encrypted when encryption enabled)

    // OIDC-specific information (if available)
    IDToken     string         // OIDC ID token (encrypted when encryption enabled)
    IDClaimsRaw map[string]any // Raw OIDC ID token claims

    // Provider-specific raw data
    RawData map[string]any // All raw data from the provider
}

// Helper methods
IsTokenExpired() bool
GetDisplayName() string
EncryptSensitiveFields(encryption TokenEncryption) error
DecryptSensitiveFields(encryption TokenEncryption) error
```

## Configuration

### Service Configuration
```go
type Config struct {
    BaseURL        string        // Application base URL (auto-generates callbacks)
    CallbackPath   string        // OAuth callback path (default: "/auth/callback")
    StateTimeout   time.Duration // State expiry (default: 10m)
    HTTPTimeout    time.Duration // Request timeout (default: 30s)
    HTTPClient     *http.Client  // Custom HTTP client (optional)
    EncryptionKey  string        // AES-256-GCM key (32 bytes recommended)
    EnablePKCE     bool          // PKCE security enhancement
    RequestOffline bool          // Request refresh tokens
    ErrorHandler   func(error)   // Non-fatal error callback
}
```

### Provider Configuration
```go
type ProviderConfig struct {
    Name         string            // Instance name (e.g., "github-enterprise")
    Type         string            // "google"|"github"|"oidc"|"wechat-h5"|"wechat-web"
    ClientID     string            // OAuth2 client ID
    ClientSecret string            // OAuth2 client secret
    Scopes       []string          // Requested permissions
    RedirectURL  string            // Custom callback URL (optional)
    IssuerURL    string            // OIDC discovery URL (oidc type only)
    AuthURL      string            // Custom auth endpoint (advanced)
    TokenURL     string            // Custom token endpoint (advanced)
    Extra        map[string]string // Provider-specific options
}
```

**Callback URL Generation**: If `RedirectURL` is empty, auto-built as `{BaseURL}{CallbackPath}/{Name}`.

## Authentication Flow

1. **BeginAuth**: Creates state + PKCE verifier + OIDC nonce, stores in session, returns auth URL
2. **User authorizes**: Provider redirects to callback with `code` & `state`
3. **CompleteAuth**: Validates state/nonce, exchanges code for tokens, fetches profile, encrypts sensitive data
4. **Token Refresh**: `GetTokenSource` wraps tokens with auto-refresh and re-encryption

## Security Features

* **State Validation**: CSRF protection with TTL (default 10min), secure random generation
* **PKCE Support**: Code challenge/verifier for public clients (`EnablePKCE: true`)
* **OIDC Security**: ID token signature validation + nonce replay protection
* **Token Encryption**: AES-256-GCM with versioned prefix `enc:v1:` (auto-skip if already encrypted)
* **Strict Mode**: When encryption enabled, all tokens must be encrypted (no mixed storage)
* **Sensitive Fields**: Configurable extra field encryption (default: `openid`, `unionid`, `user_id`, `email`)

**Encryption Key Handling**: Keys ≠32 bytes auto-hashed to 32 bytes via SHA-256. Production: use strong random 32-byte keys.

### Sensitive Field Configuration

Configure which token extra fields should be encrypted:

```go
// Minimal set (OAuth IDs only)
oauth.SetSensitiveExtraFields([]string{"openid", "unionid"})

// Extended set (include session data)
oauth.SetSensitiveExtraFields([]string{"openid", "unionid", "session_key", "phone"})

// Disable extra field encryption
oauth.SetSensitiveExtraFields([]string{})

// Check current configuration
fields := oauth.GetSensitiveExtraFields()
```

**Note**: Access tokens, refresh tokens, and ID tokens are always encrypted when encryption is enabled, regardless of this setting.

## Built-in Providers

| Provider | Type | Default Scopes | Features |
|----------|------|----------------|-----------|
| **Google** | `google` | `openid profile email` | OIDC support, ID token validation |
| **GitHub** | `github` | `user:email` | Primary email fallback |
| **WeChat H5** | `wechat-h5` | `snsapi_userinfo` | Official account login, `#wechat_redirect` |
| **WeChat Web** | `wechat-web` | `snsapi_login` | QR code login, concurrency-safe refresh |
| **Generic OIDC** | `oidc` | `openid profile email` | Discovery via `IssuerURL` |

### WeChat Specifics & Provider Creation

**WeChat Features**:
- **H5**: `snsapi_base` (silent) or `snsapi_userinfo` (with profile), URL fragment: `#wechat_redirect`
- **Web**: `snsapi_login` (QR code), concurrency-safe refresh, preserves `openid`/`unionid`

**Creating All Providers** (unified factory):
```go
// All providers use the same CreateProvider function
google, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{Type: "google", ClientID: "...", /*...*/})
github, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{Type: "github", ClientID: "...", /*...*/})
oidc, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{Type: "oidc", IssuerURL: "...", /*...*/})
wechatH5, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{Type: "wechat-h5", /*...*/})
wechatWeb, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{Type: "wechat-web", /*...*/})
```

## Session Storage

Default: in-memory (development). Production: Redis or custom implementation.

```go
// Redis for production
import "github.com/simp-lee/oauth/sessionstore"

redisStore := sessionstore.NewRedisStore("localhost:6379", "", 0)
svc, err := oauth.NewService(config, redisStore)

// Custom implementation
type CustomStore struct { /* implement sessionstore.Store interface */ }
```

## Error Handling

Use `errors.Is()` for well-known errors:

```go
user, err := svc.CompleteAuth(ctx, params)
if err != nil {
    switch {
    case errors.Is(err, oauth.ErrInvalidState):     // CSRF or expired state
    case errors.Is(err, oauth.ErrProviderNotFound): // Provider not registered
    case errors.Is(err, oauth.ErrMissingCode):      // Authorization failed
    default:                                        // Log and handle generic error
    }
}
```

**Available Error Types**: `ErrProviderNotFound`, `ErrMissingState`, `ErrInvalidState`, `ErrMissingCode`, `ErrDuplicateProviderName`, `ErrServiceClosed`, `ErrOIDCNotSupported`, `*ConfigError`

## Advanced Usage

### Multiple Provider Instances
```go
// Same provider type with different configs
googlePersonal, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{
    Name: "google-personal", Type: "google", ClientID: "personal-id", /*...*/
})
googleWork, _ := providers.CreateProvider(ctx, oauth.ProviderConfig{
    Name: "google-work", Type: "google", ClientID: "work-id", /*...*/
})
```

### Dynamic Encryption Changes
```go
// Change encryption at runtime (note: requires manual migration of existing tokens)
newEncryption := oauth.NewAESTokenEncryption([]byte("new-32-byte-key"))
err := svc.SetTokenEncryption(newEncryption)
```

### Custom Session Store
```go
type SQLStore struct { db *sql.DB }
func (s *SQLStore) Set(key, value string, ttl time.Duration) error { /* SQL logic */ }
// ... implement other Store methods
```

## Production Checklist

- [ ] **Security**: Enable PKCE (`EnablePKCE: true`)
- [ ] **Encryption**: Use strong 32-byte key, implement key rotation strategy
- [ ] **Storage**: Redis with AUTH/TLS or equivalent (not in-memory)
- [ ] **Timeouts**: Set appropriate `StateTimeout` (5-10 minutes)
- [ ] **Monitoring**: Configure `ErrorHandler` for operational insights
- [ ] **HTTPS**: Enforce TLS in production, verify redirect URIs in provider settings
- [ ] **Cleanup**: Call `Close()` on graceful shutdown

**Token Migration**: When changing encryption keys, implement application-level migration for existing encrypted user tokens.

## License

MIT — see [LICENSE](./LICENSE)