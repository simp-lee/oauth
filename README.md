# OAuth (oauth_v2) — Modern OAuth 2.0 Library for Go

[![Go Version](https://img.shields.io/badge/go-%3E%3D1.23-blue.svg)](https://golang.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/simp-lee/oauth)](https://goreportcard.com/report/github.com/simp-lee/oauth)

Clean, idiomatic OAuth 2.0 for Go. Inspired by [goth](https://github.com/markbates/goth), with explicit error types, simple APIs, safe defaults, and optional token encryption.

## Features

- **Simple API**: BeginAuth → CompleteAuth, minimal boilerplate
- **Secure defaults**: state validation (CSRF), strict provider registration, sane timeouts
- **PKCE support**: Enhanced security for public clients and SPAs
- **Token encryption**: AES‑256‑GCM for access/refresh tokens and sensitive extras (optional)
- **Pluggable storage**: in‑memory (default) and Redis; easy to add custom stores
- **Provider registry**: built-in support for Google, GitHub, and generic OIDC; extensible for custom providers
- **Multiple instances**: Support multiple instances of the same provider type with clear type/name separation
- **Concurrent initialization**: Limited concurrency for faster startup with multiple OIDC providers

## Quick Start

### Install

```bash
go get github.com/simp-lee/oauth
```

### Basic Example (GitHub OAuth)

```go
package main

import (
    "context"
    "encoding/json"
    "log"
    "net/http"
    "time"

    "github.com/simp-lee/oauth"
)

func main() {
    // Configure OAuth service
    config := &oauth.Config{
        BaseURL:      "http://localhost:8080",
        CallbackPath: "/auth/callback",
        StateTimeout: 10 * time.Minute,
        EnablePKCE:   true, // Recommended for enhanced security
        Providers: map[string]oauth.ProviderConfig{
            "github": {
                Name:         "github",         // Instance name for registration
                Type:         "github",         // Provider type (optional, defaults to Name for backward compatibility)
                ClientID:     "your-github-client-id",
                ClientSecret: "your-github-client-secret",
                Scopes:       []string{"user:email"},
            },
        },
        ErrorHandler: func(err error) {
            log.Printf("OAuth error: %v", err)
        },
    }

    svc, err := oauth.NewService(config)
    if err != nil { 
        log.Fatal(err) 
    }
    defer svc.Close()

    http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
        url, err := svc.BeginAuth(r.Context(), "github")
        if err != nil { 
            http.Error(w, err.Error(), 500)
            return 
        }
        http.Redirect(w, r, url, http.StatusFound)
    })

    // Default callback path is /auth/callback; provider suffix is required
    http.HandleFunc("/auth/callback/github", func(w http.ResponseWriter, r *http.Request) {
        user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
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
    BaseURL          string                    // optional for dev/testing; e.g. https://example.com
    CallbackPath     string                    // default: "/auth/callback"
    Providers        map[string]ProviderConfig // optional; auto-registered with concurrent OIDC discovery
    StateTimeout     time.Duration             // default: 10m
    HTTPTimeout      time.Duration             // default: 30s (if HTTPClient is nil)
    HTTPClient       *http.Client              // optional; overrides HTTPTimeout
    EnableEncryption bool                      // optional; enable AES‑GCM for tokens
    EncryptionKey    string                    // required if EnableEncryption is true
    EnablePKCE       bool                      // optional; enable PKCE for enhanced security
    InitContext      context.Context           // optional; context for provider initialization
    ErrorHandler     func(error)               // optional; receives contextual error information
}

// Helpers
cfg := oauth.DefaultConfig(baseURL)           // sensible defaults
cfg.AddProvider("wechat", appID, secret, "snsapi_login")
cfg.EnableTokenEncryption("your-32+ byte key")
cfg.SetHTTPTimeout(20 * time.Second)
```

Notes
- BaseURL can be omitted for development/testing (defaults to localhost).
- If cfg.Providers is not empty, built-in providers will be auto-registered based on configuration.
- You can also skip cfg.Providers entirely and register providers programmatically via Service.RegisterProvider.
- ClientSecret is optional for PKCE flows (public clients like SPAs).

### ProviderConfig

```go
type ProviderConfig struct {
    Name         string            // Instance name for registration (e.g., "my-google-auth")  
    Type         string            // Provider type: "google", "github", "generic-oidc", "oidc" (optional, defaults to Name for backward compatibility)
    ClientID     string
    ClientSecret string            // optional for PKCE flows (public clients)
    Scopes       []string
    RedirectURL  string            // optional override
    AuthURL      string            // optional override (for non-standard providers)
    TokenURL     string            // optional override
    UserInfoURL  string            // optional override
    IssuerURL    string            // OIDC issuer URL (for generic OIDC providers)
    Extra        map[string]string // provider-specific extras
}
```

## Providers

Built-in providers:
- **Google**: Supports OAuth2 and OIDC with automatic endpoint discovery
- **GitHub**: OAuth2 support with user profile and email fetching  
- **Generic OIDC**: Automatic endpoint discovery for any OIDC-compliant provider
- **WeChat**: Available in providers/wechat package (requires manual import and registration)

### Automatic Registration

Providers are automatically registered based on your configuration:

```go
config := &oauth.Config{
    BaseURL: "https://example.com",
    Providers: map[string]oauth.ProviderConfig{
        "google": {
            Name:         "google",
            Type:         "google",
            ClientID:     "your-google-client-id",
            ClientSecret: "your-google-client-secret",
            Scopes:       []string{"openid", "profile", "email"},
        },
        "github": {
            Name:         "github",
            Type:         "github",
            ClientID:     "your-github-client-id", 
            ClientSecret: "your-github-client-secret",
            Scopes:       []string{"user:email"},
        },
        "custom-oidc": {
            Name:         "custom-oidc",          // Instance name for registration
            Type:         "generic-oidc",        // Provider type
            ClientID:     "your-oidc-client-id",
            ClientSecret: "your-oidc-client-secret",
            IssuerURL:    "https://your-oidc-provider.com",
            Scopes:       []string{"openid", "profile", "email"},
        },
        // Multiple instances of the same provider type
        "google-staging": {
            Name:         "google-staging",
            Type:         "google",
            ClientID:     "staging-client-id",
            ClientSecret: "staging-client-secret",
            Scopes:       []string{"openid", "profile", "email"},
        },
    },
}
svc, _ := oauth.NewService(config) // All providers auto-registered with concurrent OIDC discovery
```

### Manual Registration

You can also register providers programmatically:

```go
// Register a generic OIDC provider programmatically
provider, err := oauth.NewGenericOIDCProvider(ctx, oauth.ProviderConfig{
    Name:      "keycloak",
    Type:      "generic-oidc", 
    ClientID:  "client-id",
    ClientSecret: "client-secret",
    IssuerURL: "https://auth.example.com/realms/myrealm",
    Scopes:    []string{"openid", "profile", "email"},
})
if err != nil {
    return err
}
err = svc.RegisterProvider(provider)

// Register WeChat (requires import)
import "github.com/simp-lee/oauth/providers/wechat"

wechatProvider, err := wechat.New(oauth.ProviderConfig{
    ClientID:     "your-wechat-appid",
    ClientSecret: "your-wechat-secret",
    Extra: map[string]string{
        "language": "zh_CN", // zh_CN, zh_TW, en
    },
})
if err != nil {
    return err
}
svc.RegisterProvider(wechatProvider)
```

### HTTP Client Configuration

The service uses a shared HTTP client for all OAuth operations, ensuring consistent timeouts and transport settings:

```go
// Option 1: Set custom HTTP client in config
config := &oauth.Config{
    HTTPClient: &http.Client{
        Timeout: 10 * time.Second,
        Transport: &http.Transport{
            // Custom transport settings
        },
    },
}

// Option 2: Set timeout (creates default client)
config := &oauth.Config{
    HTTPTimeout: 10 * time.Second, // Used if HTTPClient is nil
}

svc, _ := oauth.NewService(config)
// All providers automatically use the configured HTTP client via context injection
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

## Security Features

### Token Encryption

Protect sensitive token data with AES-256-GCM encryption:

```go
config := &oauth.Config{
    BaseURL:          "https://example.com",
    EnableEncryption: true,
    EncryptionKey:    "your-32-byte-encryption-key-here", // Minimum 16 bytes, recommended 32+
}
```

**Encrypted fields:**
- AccessToken
- RefreshToken  
- ID Token

**Usage:**
```go
// Tokens are automatically encrypted when returned from CompleteAuth
user, err := svc.CompleteAuth(ctx, params)

// Decrypt for API calls (decrypt in-place)
err = user.DecryptSensitiveFields(svc.tokenEncryption)
// Now user.Token contains decrypted values for API usage
```

**Key rotation:**
```go
// Decrypt with old key, encrypt with new key
oldEncryption := oauth.NewAESTokenEncryptionFromString("old-key")
newEncryption := oauth.NewAESTokenEncryptionFromString("new-key")

user.DecryptSensitiveFields(oldEncryption)
user.EncryptSensitiveFields(newEncryption)
```

### OIDC Security

The library automatically implements OIDC security best practices:

- **Nonce validation**: Automatically generated and validated for all OIDC providers to prevent ID token replay attacks
- **Standard claims validation**: Validates `aud`, `iss`, `exp`, and `nonce` claims in ID tokens
- **Automatic endpoint discovery**: Uses OIDC discovery for reliable endpoint configuration

### PKCE Support

Proof Key for Code Exchange provides additional security for public clients:

```go
config := &oauth.Config{
    EnablePKCE: true, // Recommended for enhanced security
}
```

**Note**: PKCE is only effective for authorization code flows. It does not apply to implicit flows or other OAuth2 grant types.

### Token Refresh

The library uses the standard `golang.org/x/oauth2` approach for token refresh. Instead of a custom `RefreshToken` method, use the built-in `TokenSource` mechanism:

```go
// Get provider and create TokenSource
provider, _ := svc.GetProvider("google")
tokenSource := provider.OAuth2Config().TokenSource(ctx, user.Token)

// Get fresh token (automatically refreshes if needed)
freshToken, err := tokenSource.Token()
if err != nil {
    // Handle refresh error
}

// Update user's token
user.Token = freshToken
```

This approach provides:
- **Standard OAuth2 flow**: Uses the official `golang.org/x/oauth2` patterns
- **Automatic refresh**: TokenSource handles expiration checking and refresh
- **Better error handling**: Standard OAuth2 error types
- **Simpler API**: No custom refresh methods to maintain

PKCE is automatically handled in BeginAuth and CompleteAuth when enabled.

### State Parameter Security

- **Timeout**: Default 10 minutes (configurable via StateTimeout)
- **Recommended range**: 5-10 minutes
- **Storage**: Secure temporary storage with automatic cleanup
- **Validation**: Automatic state validation prevents CSRF attacks

### Context and Timeouts

Prevent indefinite blocking during provider initialization:

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

config := &oauth.Config{
    InitContext: ctx, // Used for OIDC discovery, provider initialization
    HTTPTimeout: 30 * time.Second, // HTTP request timeout
}
```

## API Reference

### Service

```go
func NewService(cfg *Config, storage ...sessionstore.Store) (*Service, error)
func (s *Service) BeginAuth(ctx context.Context, provider string) (authURL string, err error)
func (s *Service) CompleteAuth(ctx context.Context, params url.Values) (*User, error)
func (s *Service) RegisterProvider(p Provider) error
func (s *Service) GetProvider(name string) (Provider, bool)
func (s *Service) ListProviders() []string
func (s *Service) IsEncryptionEnabled() bool
func (s *Service) Close() error
```

### Provider interface

```go
type Provider interface {
    Name() string
    OAuth2Config() *oauth2.Config
    FetchUser(ctx context.Context, token *oauth2.Token) (*User, error)
    OIDCProvider() *oidc.Provider
    ValidateIDToken(ctx context.Context, idToken string) (oidc.IDToken, error)
}
```

### User struct

```go
type User struct {
    Provider    string                 `json:"provider"`
    UserID      string                 `json:"user_id"`
    Email       string                 `json:"email,omitempty"`
    Name        string                 `json:"name,omitempty"`
    FirstName   string                 `json:"first_name,omitempty"`
    LastName    string                 `json:"last_name,omitempty"`
    NickName    string                 `json:"nickname,omitempty"`
    AvatarURL   string                 `json:"avatar_url,omitempty"`
    Location    string                 `json:"location,omitempty"`
    Token       *oauth2.Token          `json:"token"`
    IDToken     string                 `json:"id_token,omitempty"`
    IDClaims    oidc.IDToken           `json:"-"`
    IDClaimsRaw map[string]interface{} `json:"id_claims,omitempty"`
    RawData     map[string]any         `json:"raw_data,omitempty"`
}

func (u *User) IsTokenExpired() bool
func (u *User) GetDisplayName() string
func (u *User) EncryptSensitiveFields(encryption TokenEncryption) error
func (u *User) DecryptSensitiveFields(encryption TokenEncryption) error
```

### Configuration Helpers

```go
func CreateProvider(ctx context.Context, config ProviderConfig) (Provider, error)
func NewGoogleProvider(ctx context.Context, config ProviderConfig) (*GoogleProvider, error)
func NewGitHubProvider(ctx context.Context, config ProviderConfig) (*GitHubProvider, error)
func NewGenericOIDCProvider(ctx context.Context, config ProviderConfig) (*GenericOIDCProvider, error)
```

## Error Handling

The library provides comprehensive error handling with specific error types and improved error aggregation.

### Well-Known Errors

```go
var (
    ErrProviderNotFound      = errors.New("oauth: provider not found")
    ErrMissingState         = errors.New("oauth: missing state parameter")
    ErrInvalidState         = errors.New("oauth: invalid or expired state")
    ErrProviderMismatch     = errors.New("oauth: provider mismatch")
    ErrInvalidToken         = errors.New("oauth: invalid or expired token")
    ErrMissingCode          = errors.New("oauth: missing authorization code")
    ErrOIDCNotSupported     = errors.New("oauth: OIDC not supported by this provider")
    ErrDuplicateProviderName = errors.New("oauth: duplicate provider name")
    ErrServiceClosed        = errors.New("oauth: service has been closed")
)
```

### Error Usage Examples

```go
user, err := svc.CompleteAuth(ctx, "github", params)
if err != nil {
    switch {
    case errors.Is(err, oauth.ErrProviderNotFound):
        // Handle provider not found
    case errors.Is(err, oauth.ErrInvalidState):
        // Handle CSRF attack or expired state
    case errors.Is(err, oauth.ErrServiceClosed):
        // Service was closed, need to recreate
    default:
        // Handle other errors
    }
}

// Closing service with error aggregation (uses errors.Join for Go 1.20+)
err := svc.Close()
if err != nil {
    // Can use errors.Is() and errors.As() on aggregated errors
    log.Printf("Close errors: %v", err)
}
```

### Error Context Enhancement

The library provides contextual error information for better debugging:

```go
config := &oauth.Config{
    ErrorHandler: func(err error) {
        // Receives contextual error information like:
        // "oauth operation 'auto-register' failed for provider 'custom-oidc': ..."
        log.Printf("OAuth error: %v", err)
    },
}

type Provider interface {
    Name() string
    OAuth2Config() *oauth2.Config
    FetchUser(ctx context.Context, token *oauth2.Token) (*User, error)
    OIDCProvider() *oidc.Provider
    ValidateIDToken(ctx context.Context, idToken string) (oidc.IDToken, error)
}
```

User structure

```go
type User struct {
    Provider string               // Provider name  
    UserID   string               // Provider's user ID
    Email    string               // User email
    Name     string               // Full name
    FirstName string              // First name
    LastName  string              // Last name
    NickName  string              // Nickname
    AvatarURL string              // Avatar image URL
    Location  string              // User location
    Token     *oauth2.Token       // OAuth2 token
    IDToken   string              // OIDC ID token (if available)
    IDClaimsRaw map[string]interface{} // OIDC claims (if available)
    RawData   map[string]any       // Raw provider data
}
```

## Errors

```go
var (
    ErrProviderNotFound = errors.New("oauth: provider not found")
    ErrMissingState     = errors.New("oauth: missing state parameter")
    ErrInvalidState     = errors.New("oauth: invalid or expired state")
    ErrProviderMismatch = errors.New("oauth: provider mismatch")
    ErrInvalidToken     = errors.New("oauth: invalid or expired token")
    ErrMissingCode      = errors.New("oauth: missing authorization code")
    ErrOIDCNotSupported = errors.New("oauth: OIDC not supported by this provider")
)

type ConfigError struct { Field, Message string }
type ProviderError struct { Provider, Code, Message string }
```

## Examples

See `examples/` for runnable applications:
- `basic/`: minimal GitHub/Google OAuth login with in-memory store
- `redis-storage/`: production-ready setup with Redis session storage
- `encryption/`: token encryption and decryption examples
- `html-ui/`: complete web UI with styled interface and user profiles
- `improved/`: comprehensive example with all security features enabled

## Production Deployment

### Recommended Configuration

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

config := &oauth.Config{
    BaseURL:          "https://yourdomain.com",
    CallbackPath:     "/auth/callback",
    StateTimeout:     10 * time.Minute,
    EnableEncryption: true,
    EncryptionKey:    os.Getenv("OAUTH_ENCRYPTION_KEY"), // 32+ bytes
    EnablePKCE:       true,
    InitContext:      ctx,
    HTTPTimeout:      30 * time.Second,
    ErrorHandler: func(err error) {
        log.Printf("OAuth error: %v", err)
        // Send to monitoring system
    },
    Providers: map[string]oauth.ProviderConfig{
        // Your provider configurations
    },
}

// Use Redis for session storage
redisStore := sessionstore.NewRedis("localhost:6379", "", 0)
svc, err := oauth.NewService(config, redisStore)
if err != nil {
    log.Fatal(err)
}
defer svc.Close()
```

### Security Best Practices

1. **State Management**: Default 10-minute timeout with secure random generation
2. **PKCE**: Enable for enhanced security, especially for public clients
3. **Token Encryption**: Use strong 32+ byte keys, implement key rotation
4. **Context Timeouts**: Prevent indefinite blocking during provider initialization
5. **Error Handling**: Implement comprehensive error handling and monitoring
6. **Service Lifecycle**: Properly close services for resource cleanup

### Graceful Shutdown

```go
func gracefulShutdown(svc *oauth.Service) {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    
    done := make(chan error, 1)
    go func() {
        done <- svc.Close()
    }()
    
    select {
    case err := <-done:
        if err != nil {
            log.Printf("Service close error: %v", err)
        }
    case <-ctx.Done():
        log.Printf("Service close timeout")
    }
}
```

**Important**: Once a service is closed, it cannot be reused. Any subsequent calls to service methods will return `ErrServiceClosed`. Create a new service instance if needed.

## License

MIT License. See [LICENSE](LICENSE) for details.








