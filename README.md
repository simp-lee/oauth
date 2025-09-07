# OAuth (oauth_v2) — Modern OAuth 2.0 Library for Go

[![Go Version](https://img.shields.io/badge/go-%3E%3D1.23-blue.svg)](https://golang.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/simp-lee/oauth)](https://goreportcard.com/report/github.com/simp-lee/oauth)

Clean, idiomatic OAuth 2.0 for Go. Inspired by [goth](https://github.com/markbates/goth), with explicit error types, simple APIs, safe defaults, and optional token encryption.

## Features

- **Simple API**: BeginAuth → CompleteAuth, minimal boilerplate
- **Secure defaults**: state validation (CSRF), strict provider registration, sane timeouts
- **PKCE support**: Enhanced security for public clients and SPAs
- **Smart configuration**: Auto-configured scopes and endpoints - convention over configuration
- **Token encryption**: AES‑256‑GCM for access/refresh tokens and sensitive extras (optional, configurable)
- **Configurable sensitive fields**: Customize which extra fields are encrypted for your use case
- **Pluggable storage**: in‑memory (default) and Redis; easy to add custom stores
- **Provider registry**: built-in support for Google, GitHub, WeChat, and OIDC; extensible for custom providers
- **Multiple instances**: Support multiple instances of the same provider type with clear type/name separation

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
        ErrorHandler: func(err error) {
            log.Printf("OAuth error: %v", err)
        },
    }

    svc, err := oauth.NewService(config)
    if err != nil { 
        log.Fatal(err) 
    }
    defer svc.Close()

    // Register GitHub provider
    err = svc.RegisterProvider(&providers.GitHubProvider{
        BaseProvider: oauth.NewProvider("github", &oauth2.Config{
            ClientID:     "your-github-client-id",
            ClientSecret: "your-github-client-secret",
            Scopes:       []string{"user:email"},
            Endpoint:     github.Endpoint,
        }),
    })
    if err != nil {
        log.Fatal(err)
    }

    http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
        url, err := svc.BeginAuth(r.Context(), "github")
        if err != nil { 
            http.Error(w, err.Error(), 500)
            return 
        }
        http.Redirect(w, r, url, http.StatusFound)
    })

    // Callback URL format: {baseURL}{callbackPath}/{providerName}
    // Example: http://localhost:8080/auth/callback/github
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
    BaseURL        string        // optional for dev/testing; e.g. https://example.com
    CallbackPath   string        // default: "/auth/callback"
    StateTimeout   time.Duration // default: 10m
    HTTPTimeout    time.Duration // default: 30s (if HTTPClient is nil)
    HTTPClient     *http.Client  // optional; overrides HTTPTimeout
    EncryptionKey  string        // optional; if provided, AES‑GCM encryption is enabled
    EnablePKCE     bool          // optional; enable PKCE for enhanced security
    ErrorHandler   func(error)   // optional; receives contextual error information
    RequestOffline bool          // optional; request offline access by default
}

// Note: Providers must be registered programmatically using svc.RegisterProvider()
```

Notes
- BaseURL can be omitted for development/testing (defaults to localhost:8080).
- Providers must be registered programmatically via Service.RegisterProvider after creating the service.
- Encryption is enabled automatically when EncryptionKey is provided (non-empty).
- ClientSecret is optional for PKCE flows (public clients like SPAs).

### Callback URL Construction

The library automatically constructs callback URLs following this pattern:
```
{baseURL}{callbackPath}/{providerName}
```

Examples:
- Production: `https://example.com/auth/callback/github`
- Development: `http://localhost:8080/auth/callback/google` (default BaseURL)
- Custom path: `https://example.com/oauth/callback/wechat` (if CallbackPath is "/oauth/callback")

**Important**: Provider names in URLs are automatically escaped for safety. Characters like '/' in provider names are replaced with '_' before URL encoding.

### ProviderConfig

```go
type ProviderConfig struct {
    Name         string            // Instance name for registration (e.g., "my-google-auth")  
    Type         string            // Provider type: "google", "github", "oidc" (optional, defaults to Name for backward compatibility)
    ClientID     string
    ClientSecret string            // optional for PKCE flows (public clients)
    Scopes       []string
    RedirectURL  string            // optional override
    AuthURL      string            // optional override (for non-standard providers)
    TokenURL     string            // optional override
    IssuerURL    string            // OIDC issuer URL (for OIDC providers)
    Extra        map[string]string // provider-specific extras
}
```

## Providers

Built-in providers:
- **Google**: Supports OAuth2 and OIDC with automatic endpoint discovery
- **GitHub**: OAuth2 support with user profile and email fetching  
- **OIDC**: Automatic endpoint discovery for any OIDC-compliant provider
- **WeChat**: Multiple authorization types supported (H5, Web, Mobile) with custom refresh token implementation

### WeChat Authorization Types

WeChat supports different authorization flows for different use cases. **New in v2**: Simplified API with automatic scope configuration!

```go
import "github.com/simp-lee/oauth/providers"

// 1. WeChat Service Account Web Authorization (微信服务号网页授权)
// For webpages opened within WeChat built-in browser
h5Provider, err := providers.NewWeChatH5Provider(ctx, oauth.ProviderConfig{
    ClientID:     "service-account-appid",
    ClientSecret: "service-account-secret", 
    RedirectURL:  "https://yoursite.com/callback",
    // ✨ Scopes automatically set to ["snsapi_userinfo"] - no configuration needed!
    // Override if needed: Scopes: []string{"snsapi_base"} for silent auth
})

// 2. WeChat Open Platform Website Authorization (微信开放平台网站授权)  
// For PC websites with QR code scan login
webProvider, err := providers.NewWeChatWebProvider(ctx, oauth.ProviderConfig{
    ClientID:     "open-platform-appid",
    ClientSecret: "open-platform-secret",
    RedirectURL:  "https://yoursite.com/callback", 
    // ✨ Scopes automatically set to ["snsapi_login"] - no configuration needed!
    // Cannot be overridden - required by WeChat Open Platform
})
```

**Key Benefits:**
- 🎯 **Convention over configuration**: Just provide your credentials
- 🔒 **Correct by default**: Auto-configured scopes match WeChat's requirements  
- 🚀 **Faster setup**: No need to remember WeChat-specific scope names
- 🛡️ **Error prevention**: Prevents invalid scope configurations

See [examples/wechat-types](examples/wechat-types) for complete working examples.

### Manual Provider Registration

You can register providers programmatically after creating the service:

```go
// Register a generic OIDC provider programmatically
provider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
    Name:      "keycloak",
    Type:      "oidc", 
    ClientID:  "client-id",
    ClientSecret: "client-secret",
    IssuerURL: "https://auth.example.com/realms/myrealm",
    Scopes:    []string{"openid", "profile", "email"},
})
if err != nil {
    return err
}
err = svc.RegisterProvider(provider)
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

### Sensitive Fields Configuration

Control which token extra fields are encrypted by configuring the sensitive fields list:

```go
import "github.com/simp-lee/oauth"

// Configure application-wide (affects all encryption operations)
oauth.SetSensitiveExtraFields([]string{"openid", "unionid"}) // Only OAuth IDs
oauth.SetSensitiveExtraFields([]string{"openid", "unionid", "session_key", "phone"}) // Extended set
oauth.SetSensitiveExtraFields([]string{}) // Disable extra field encryption

// Get current configuration
currentFields := oauth.GetSensitiveExtraFields()
```

**Key points:**
- **Thread-safe**: Can be called concurrently from multiple goroutines
- **Global scope**: Affects all encryption/decryption operations across the application
- **Default fields**: `openid`, `unionid`, `user_id`, `email`
- **Performance**: Only configured fields are processed during encryption/decryption

### Token Encryption

Protect sensitive token data with AES-256-GCM encryption:

```go
config := &oauth.Config{
    BaseURL:       "https://example.com",
    EncryptionKey: "your-32-byte-encryption-key-here", // Minimum 16 bytes, recommended 32+
}
```

**Encrypted fields:**
- AccessToken
- RefreshToken  
- ID Token
- Configurable extra fields (default: `openid`, `unionid`, `user_id`, `email`)

**Usage:**
```go
// Tokens are automatically encrypted when returned from CompleteAuth
user, err := svc.CompleteAuth(ctx, params)

// To decrypt for API calls, get the encryption interface from the service
encryption := svc.GetTokenEncryption()
err = user.DecryptSensitiveFields(encryption)
// Now user.Token contains decrypted values for API usage
```

**Configurable sensitive fields:**
```go
import "github.com/simp-lee/oauth"

// Configure which extra fields should be encrypted (thread-safe)
oauth.SetSensitiveExtraFields([]string{"openid", "unionid"}) // Only OAuth IDs
oauth.SetSensitiveExtraFields([]string{"openid", "unionid", "session_key", "phone"}) // Extended set
oauth.SetSensitiveExtraFields([]string{}) // No extra field encryption

// Get current configuration
fields := oauth.GetSensitiveExtraFields()
```

**Default sensitive fields**: `openid`, `unionid`, `user_id`, `email`

**Key rotation:**
```go
// Decrypt with old key, encrypt with new key
oldEncryption := oauth.NewAESTokenEncryptionFromString("old-key")
newEncryption := oauth.NewAESTokenEncryptionFromString("new-key")

// IMPORTANT: Ensure no concurrent token refresh operations are using the old encryption
// before switching to the new encryption key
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

The library uses the standard `golang.org/x/oauth2` approach for token refresh, with automatic encryption handling when enabled:

#### Standard Token Refresh (Recommended)

```go
// Using the service's GetTokenSource method (recommended)
// This automatically handles encryption/decryption
tokenSource, err := svc.GetTokenSource(ctx, "github", user.Token)
if err != nil {
    // Handle error
}

// Get fresh token (handles encryption automatically)
freshToken, err := tokenSource.Token()
if err != nil {
    // Handle refresh error
}

// **IMPORTANT: The returned token is already encrypted if encryption is enabled**
// **You can directly persist it without calling EncryptSensitiveFields again**
user.Token = freshToken
```

#### Manual Token Refresh (Advanced)

```go
// Get provider directly
provider, _ := svc.GetProvider("wechat") // or "google", "github", etc.

// IMPORTANT: If using encryption, decrypt tokens first
if svc.IsEncryptionEnabled() {
    err := user.DecryptSensitiveFields(svc.GetTokenEncryption())
    if err != nil {
        // Handle decryption error
        return err
    }
}

// Create TokenSource with decrypted token
tokenSource := provider.TokenSource(ctx, user.Token)

// Get fresh token (uses correct refresh endpoint automatically)
freshToken, err := tokenSource.Token()
if err != nil {
    // Handle refresh error
}

// Update user's token
user.Token = freshToken

// IMPORTANT: Re-encrypt if encryption is enabled
if svc.IsEncryptionEnabled() {
    err := user.EncryptSensitiveFields(svc.GetTokenEncryption())
    if err != nil {
        // Handle encryption error
        return err
    }
}
```

**Important Notes:**
- **Always decrypt before API calls**: If encryption is enabled, tokens must be decrypted before making external API requests
- **Use service's GetTokenSource**: The recommended approach automatically handles encryption/decryption
- **GetTokenSource auto-encryption**: **Tokens returned by GetTokenSource().Token() are automatically encrypted if encryption is enabled. No need to call EncryptSensitiveFields again - this prevents double encryption and allows direct persistence.**
- **Manual approach risks**: Forgetting to decrypt/encrypt can cause API failures

This approach provides:
- **Unified interface**: All providers use the same `TokenSource` method
- **Automatic refresh**: TokenSource handles expiration checking and refresh
- **Provider-specific handling**: Custom refresh endpoints are automatically handled
- **Standard OAuth2 flow**: Uses the official `golang.org/x/oauth2` patterns
- **Better error handling**: Standard OAuth2 error types

PKCE is automatically handled in BeginAuth and CompleteAuth when enabled.

### State Parameter Security

- **Timeout**: Default 10 minutes (configurable via StateTimeout)
- **Recommended range**: 5-10 minutes
- **Storage**: Secure temporary storage with automatic cleanup
- **Validation**: Automatic state validation prevents CSRF attacks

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
// All providers automatically use the configured HTTP client
```

### Context and Timeout Management

The library provides unified and intelligent context management through the `applyContext()` method:

```go
// All public methods that use contexts follow the same pattern:
// 1. Apply consistent timeout and HTTP client configuration
// 2. Proper resource cleanup with defer cancel()

// Option 1: Use request-specific timeout (overrides service default)
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
user, err := svc.CompleteAuth(ctx, params) // Uses 5s timeout

// Option 2: Use service default timeout
user, err := svc.CompleteAuth(context.Background(), params) // Uses service HTTPTimeout

// Option 3: No timeout limit (not recommended for production)
user, err := svc.CompleteAuth(context.TODO(), params)
```

**Unified Context Processing:**
- All methods with `context.Context` parameter use `applyContext()` internally
- Consistent timeout application across all operations
- Automatic HTTP client injection for oauth2 operations
- Proper resource management with cancel functions

**Timeout Priority:**
1. **Request context deadline** (highest priority)
2. **Service HTTPTimeout** (fallback for contexts without deadline)
3. **No timeout** (only if both above are unset)

**Methods Using Context:**
- `CompleteAuth(ctx, params)` - Token exchange and user fetch
- `GetTokenSource(ctx, provider, token)` - Token refresh operations
- `BeginAuth(ctx, provider)` - URL generation (no HTTP operations)

**Best Practices:**
- Set reasonable service-level defaults (e.g., 30s)
- Use request-specific timeouts for critical operations
- Always handle timeout errors gracefully

## API Reference

### Service

```go
func NewService(cfg *Config, storage ...sessionstore.Store) (*Service, error)
func (s *Service) BeginAuth(ctx context.Context, provider string) (authURL string, err error)
func (s *Service) CompleteAuth(ctx context.Context, params url.Values) (*User, error)
func (s *Service) RegisterProvider(p Provider) error
func (s *Service) GetProvider(name string) (Provider, bool)
// GetTokenSource returns a TokenSource that automatically handles encryption.
// **Refreshed tokens are automatically encrypted if encryption is enabled - ready for direct persistence.**
func (s *Service) GetTokenSource(ctx context.Context, providerName string, token *oauth2.Token) (oauth2.TokenSource, error)
func (s *Service) ListProviders() []string
func (s *Service) IsEncryptionEnabled() bool
func (s *Service) GetTokenEncryption() TokenEncryption
func (s *Service) Close() error
```

### Provider interface

```go
type Provider interface {
    Name() string                            // Returns unique provider name for callback routing and registration lookup
    OAuth2Config() *oauth2.Config
    TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource // Unified token refresh handling
    FetchUser(ctx context.Context, token *oauth2.Token) (*User, error)
    OIDCProvider() *oidc.Provider
    ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error)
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
    IDClaimsRaw map[string]any         `json:"id_claims,omitempty"`
    RawData     map[string]any         `json:"raw_data,omitempty"`
}

func (u *User) IsTokenExpired() bool
func (u *User) GetDisplayName() string
func (u *User) EncryptSensitiveFields(encryption TokenEncryption) error
func (u *User) DecryptSensitiveFields(encryption TokenEncryption) error
```

### Configuration Helpers

```go
func providers.CreateProvider(ctx context.Context, config ProviderConfig) (Provider, error)
func NewGoogleProvider(ctx context.Context, config ProviderConfig) (*GoogleProvider, error)
func NewGitHubProvider(ctx context.Context, config ProviderConfig) (*GitHubProvider, error)
func NewOIDCProvider(ctx context.Context, config ProviderConfig) (*OIDCProvider, error)
```

### Sensitive Fields Configuration

```go
// Configure which token extra fields should be encrypted
func SetSensitiveExtraFields(fields []string)
func GetSensitiveExtraFields() []string

// Default sensitive fields: ["openid", "unionid", "user_id", "email"]
var DefaultSensitiveExtraFields []string
```

## Error Handling

The library provides comprehensive error handling with specific error types and improved error aggregation.

### Well-Known Errors

```go
var (
    ErrProviderNotFound      = errors.New("oauth: provider not found")
    ErrMissingState         = errors.New("oauth: missing state parameter")
    ErrInvalidState         = errors.New("oauth: invalid or expired state")
    ErrMissingCode          = errors.New("oauth: missing authorization code")
    ErrOIDCNotSupported     = errors.New("oauth: OIDC not supported by this provider")
    ErrDuplicateProviderName = errors.New("oauth: duplicate provider name")
    ErrServiceClosed        = errors.New("oauth: service has been closed")
)
```

### Error Usage Examples

```go
user, err := svc.CompleteAuth(ctx, params)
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
```

## Examples

See `examples/` for runnable applications:
- `basic/`: minimal GitHub/Google OAuth login with in-memory store
- `redis-storage/`: production-ready setup with Redis session storage
- `encryption/`: token encryption, decryption, and sensitive fields configuration examples
- `html-ui/`: complete web UI with styled interface and user profiles
- `improved/`: comprehensive example with all security features enabled

## Production Deployment

### Recommended Configuration

```go
import "github.com/simp-lee/oauth"

// Configure sensitive fields before creating service
oauth.SetSensitiveExtraFields([]string{"openid", "unionid", "user_id", "email"}) // Default
// oauth.SetSensitiveExtraFields([]string{"openid", "unionid"}) // Minimal for performance
// oauth.SetSensitiveExtraFields([]string{}) // Disable extra field encryption

config := &oauth.Config{
    BaseURL:       "https://yourdomain.com",
    CallbackPath:  "/auth/callback",
    StateTimeout:  10 * time.Minute,
    EncryptionKey: os.Getenv("OAUTH_ENCRYPTION_KEY"), // 32+ bytes
    EnablePKCE:    true,
    HTTPTimeout:   30 * time.Second,
    ErrorHandler: func(err error) {
        log.Printf("OAuth error: %v", err)
        // Send to monitoring system
    },
}

// Use Redis for session storage
rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
redisStore, err := sessionstore.NewRedis(rdb, context.Background())
if err != nil {
    log.Fatal(err)
}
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
4. **Sensitive Fields**: Configure appropriate sensitive fields for your use case
5. **HTTP Timeouts**: Configure appropriate timeouts for OAuth operations
6. **Error Handling**: Implement comprehensive error handling and monitoring
7. **Service Lifecycle**: Properly close services for resource cleanup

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








