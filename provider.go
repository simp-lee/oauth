package oauth

import (
	"context"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Provider defines the interface for OAuth2 and OIDC providers.
// This unified interface reduces complexity by combining OAuth2 and OIDC capabilities.
type Provider interface {
	// Name returns the provider name (e.g., "google", "github", "wechat")
	Name() string

	// OAuth2Config returns the oauth2.Config for this provider
	OAuth2Config() *oauth2.Config

	// FetchUser retrieves user information using the OAuth2 token
	FetchUser(ctx context.Context, token *oauth2.Token) (*User, error)

	// OIDCProvider returns the OIDC provider (if supported), nil otherwise
	OIDCProvider() *oidc.Provider

	// ValidateIDToken validates OIDC ID token and returns claims (if OIDC is supported)
	ValidateIDToken(ctx context.Context, idToken string) (oidc.IDToken, error)
}

// BaseProvider provides common functionality for OAuth2 providers
type BaseProvider struct {
	name         string
	oauth2Config *oauth2.Config
	oidcProvider *oidc.Provider // nil if OIDC not supported
}

// NewProvider creates a new provider with optional OIDC support.
// If no oidcProvider is provided, only OAuth2 functionality will be available.
func NewProvider(name string, config *oauth2.Config, oidcProvider ...*oidc.Provider) *BaseProvider {
	bp := &BaseProvider{
		name:         name,
		oauth2Config: config,
	}

	// Set OIDC provider if provided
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

// OIDCProvider returns the OIDC provider
func (bp *BaseProvider) OIDCProvider() *oidc.Provider {
	return bp.oidcProvider
}

// ValidateIDToken validates an OIDC ID token
func (bp *BaseProvider) ValidateIDToken(ctx context.Context, idToken string) (oidc.IDToken, error) {
	if bp.oidcProvider == nil {
		return oidc.IDToken{}, ErrOIDCNotSupported
	}

	verifier := bp.oidcProvider.Verifier(&oidc.Config{
		ClientID: bp.oauth2Config.ClientID,
	})

	token, err := verifier.Verify(ctx, idToken)
	if err != nil {
		return oidc.IDToken{}, err
	}
	return *token, nil
}

// ProviderConfig holds configuration for creating providers
type ProviderConfig struct {
	Name         string            `json:"name"` // Instance name for registration (e.g., "my-google-auth")
	Type         string            `json:"type"` // Provider type (e.g., "google", "github", "generic-oidc")
	ClientID     string            `json:"client_id"`
	ClientSecret string            `json:"client_secret"`
	Scopes       []string          `json:"scopes,omitempty"`
	RedirectURL  string            `json:"redirect_url,omitempty"`
	AuthURL      string            `json:"auth_url,omitempty"`      // Custom auth URL (for non-standard providers)
	TokenURL     string            `json:"token_url,omitempty"`     // Custom token URL
	UserInfoURL  string            `json:"user_info_url,omitempty"` // Custom userinfo URL
	IssuerURL    string            `json:"issuer_url,omitempty"`    // OIDC issuer URL
	Extra        map[string]string `json:"extra,omitempty"`         // Provider-specific options (e.g., WeChat language setting)
}

// CreateProvider creates a provider instance from config.
// This is a public function that allows external users to create providers
// with consistent context usage.
func CreateProvider(ctx context.Context, config ProviderConfig) (Provider, error) {
	// Determine provider type - fallback to Name for backward compatibility
	providerType := config.Type
	if providerType == "" {
		providerType = config.Name
	}

	switch strings.ToLower(providerType) {
	case "google":
		return NewGoogleProvider(ctx, config)
	case "github":
		return NewGitHubProvider(ctx, config)
	case "generic-oidc", "oidc":
		return NewGenericOIDCProvider(ctx, config)
	default:
		return nil, fmt.Errorf("provider type '%s' not supported", providerType)
	}
}
