package oauth

import (
	"context"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Provider represents an OAuth2 provider (e.g., Google, GitHub, WeChat).
type Provider interface {
	// Name returns the provider name (e.g., "google", "github", "wechat")
	Name() string

	// OAuth2Config returns the oauth2.Config for this provider
	OAuth2Config() *oauth2.Config

	// AuthCodeURL generates the URL for the authorization request
	// This allows providers to customize the authorization URL (e.g., WeChat's #wechat_redirect fragment)
	AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string

	// TokenSource returns a TokenSource for handling token refresh
	// This allows providers to implement custom refresh logic (e.g., WeChat's non-standard endpoint)
	TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource

	// FetchUser retrieves user information using the OAuth2 token
	FetchUser(ctx context.Context, token *oauth2.Token) (*User, error)

	// OIDCProvider returns the OIDC provider (if supported), nil otherwise
	OIDCProvider() *oidc.Provider

	// ValidateIDToken validates an OIDC ID token and returns the parsed token (if OIDC is supported)
	ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error)
}

// BaseProvider provides common functionality for OAuth2 providers
type BaseProvider struct {
	name         string
	oauth2Config *oauth2.Config
	oidcProvider *oidc.Provider // nil if OIDC not supported
}

// NewProvider creates a new base provider with optional OIDC support
// If no OIDC provider is provided, only OAuth2 functionality will be available.
func NewProvider(name string, config *oauth2.Config, oidcProvider ...*oidc.Provider) *BaseProvider {
	bp := &BaseProvider{
		name:         name,
		oauth2Config: config,
	}

	if len(oidcProvider) > 0 && oidcProvider[0] != nil {
		bp.oidcProvider = oidcProvider[0]
	}

	return bp
}

// Name returns the provider name
func (bp *BaseProvider) Name() string {
	return bp.name
}

// OAuth2Config returns the OAuth2 configuration
func (bp *BaseProvider) OAuth2Config() *oauth2.Config {
	return bp.oauth2Config
}

// AuthCodeURL generates the default authorization URL
func (bp *BaseProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	return bp.oauth2Config.AuthCodeURL(state, opts...)
}

// TokenSource returns the default OAuth2 TokenSource
func (bp *BaseProvider) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	return bp.oauth2Config.TokenSource(ctx, token)
}

// OIDCProvider returns the OIDC provider
func (bp *BaseProvider) OIDCProvider() *oidc.Provider {
	return bp.oidcProvider
}

// ValidateIDToken validates an OIDC ID token
func (bp *BaseProvider) ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error) {
	if bp.oidcProvider == nil {
		return nil, ErrOIDCNotSupported
	}

	verifier := bp.oidcProvider.Verifier(&oidc.Config{
		ClientID: bp.oauth2Config.ClientID,
	})

	return verifier.Verify(ctx, idToken)
}

// ProviderConfig holds configuration for creating providers
type ProviderConfig struct {
	Name         string            `json:"name"` // Instance name for registration (e.g., "my-google-auth")
	Type         string            `json:"type"` // Provider type (e.g., "google", "github", "generic-oidc")
	ClientID     string            `json:"client_id"`
	ClientSecret string            `json:"client_secret"`
	Scopes       []string          `json:"scopes,omitempty"`
	RedirectURL  string            `json:"redirect_url,omitempty"`
	AuthURL      string            `json:"auth_url,omitempty"`   // Custom auth URL (for non-standard providers)
	TokenURL     string            `json:"token_url,omitempty"`  // Custom token URL
	IssuerURL    string            `json:"issuer_url,omitempty"` // OIDC issuer URL
	Extra        map[string]string `json:"extra,omitempty"`      // Provider-specific options (e.g., WeChat language setting)
}
