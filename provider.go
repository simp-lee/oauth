package oauth

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Provider needs to be implemented for each 3rd party authentication provider
// e.g. Facebook, Twitter, etc...
type Provider interface {
	// Name returns the name of the provider.
	Name() string

	// BeginAuth starts the OAuth authentication process.
	BeginAuth(ctx context.Context, state string) (Session, error)

	// FetchUser retrieves user information after successful authentication.
	FetchUser(ctx context.Context, session Session) (*User, error)

	// RefreshToken get new access token based on the refresh token.
	RefreshToken(ctx context.Context, refreshToken string) (*Token, error)

	// SetCallbackURL sets the callback URL for this provider.
	SetCallbackURL(url string)

	// UnmarshalSession creates a session from marshaled data.
	UnmarshalSession(data string) (Session, error)
}

// OIDCProvider extends Provider interface to support OpenID Connect.
// Providers that implement this interface can provide enhanced OIDC features
// like ID Token validation and OIDC-compliant user information.
type OIDCProvider interface {
	Provider

	// BeginOIDCAuth starts OIDC authentication with nonce support.
	BeginOIDCAuth(ctx context.Context, state string, nonce string) (Session, error)

	// FetchOIDCUser retrieves OIDC-enhanced user information including ID Token claims.
	// Falls back to standard FetchUser if OIDC features are not available.
	FetchOIDCUser(ctx context.Context, session Session) (*OIDCUser, error)

	// ValidateIDToken validates an OIDC ID Token and returns the claims.
	ValidateIDToken(ctx context.Context, idToken string, nonce string) (*IDTokenClaims, error)

	// GetDiscoveryDocument retrieves the OIDC discovery document.
	GetDiscoveryDocument(ctx context.Context) (*DiscoveryDocument, error)

	// GetJWKS retrieves the JSON Web Key Set for token validation.
	GetJWKS(ctx context.Context) (*JSONWebKeySet, error)
}

// HTTPClientAware is an optional extension that a Provider may implement to
// receive a shared *http.Client from the Service. This allows centralizing
// HTTP timeouts, transports, and proxy settings via Config.HTTPClient/HTTPTimeout
// while keeping the Provider interface stable.
type HTTPClientAware interface {
	SetHTTPClient(client *http.Client)
}

// Token represents OAuth tokens.
type Token struct {
	AccessToken  string     `json:"access_token"`
	RefreshToken string     `json:"refresh_token,omitempty"`
	TokenType    string     `json:"token_type,omitempty"`
	ExpiresIn    int        `json:"expires_in,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Scope        string     `json:"scope,omitempty"`
}

// IsExpired checks if the token is expired.
func (t *Token) IsExpired() bool {
	if t.ExpiresAt == nil {
		return false // No expiration time set
	}
	return time.Now().After(*t.ExpiresAt)
}

// Valid checks if the token is valid (has access token and not expired).
func (t *Token) Valid() bool {
	return t.AccessToken != "" && !t.IsExpired()
}

// EncryptSensitiveFields encrypts the sensitive token fields using the provided encryption.
func (t *Token) EncryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil {
		return nil // No encryption provided
	}

	// Encrypt access token
	if t.AccessToken != "" {
		encrypted, err := encryption.Encrypt(t.AccessToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt access token: %w", err)
		}
		t.AccessToken = encrypted
	}

	// Encrypt refresh token
	if t.RefreshToken != "" {
		encrypted, err := encryption.Encrypt(t.RefreshToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt refresh token: %w", err)
		}
		t.RefreshToken = encrypted
	}

	return nil
}

// DecryptSensitiveFields decrypts the sensitive token fields using the provided encryption.
func (t *Token) DecryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil {
		return nil // No encryption provided
	}

	// Decrypt access token
	if t.AccessToken != "" {
		decrypted, err := encryption.Decrypt(t.AccessToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt access token: %w", err)
		}
		t.AccessToken = decrypted
	}

	// Decrypt refresh token
	if t.RefreshToken != "" {
		decrypted, err := encryption.Decrypt(t.RefreshToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt refresh token: %w", err)
		}
		t.RefreshToken = decrypted
	}

	return nil
}

// ProviderConfig holds configuration for a specific OAuth provider.
// Optional fields use standard `omitempty` JSON tags for clean serialization.
type ProviderConfig struct {
	// Type allows using an alias key in Config.Providers while selecting a built-in provider by type (e.g., "wechat").
	// If empty, the map key will be used as the provider type.
	Type         string            `json:"type,omitempty"`
	ClientID     string            `json:"client_id"`
	ClientSecret string            `json:"client_secret"`
	Scopes       []string          `json:"scopes,omitempty"`
	AuthURL      string            `json:"auth_url,omitempty"`
	TokenURL     string            `json:"token_url,omitempty"`
	UserInfoURL  string            `json:"user_info_url,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

// OIDC-specific structures

// OIDCUser extends User with OIDC-specific information
type OIDCUser struct {
	*User                   // Embed standard User
	IDToken  string         `json:"id_token,omitempty"`
	IDClaims *IDTokenClaims `json:"id_claims,omitempty"`
	Subject  string         `json:"subject,omitempty"`  // OIDC sub claim
	Verified bool           `json:"verified,omitempty"` // Email verification status
}

// IDTokenClaims represents OIDC ID Token claims
type IDTokenClaims struct {
	// Required standard claims
	Sub string `json:"sub"` // Subject Identifier
	Aud string `json:"aud"` // Audience
	Iss string `json:"iss"` // Issuer
	Exp int64  `json:"exp"` // Expiration Time
	Iat int64  `json:"iat"` // Issued At

	// Optional standard claims
	Nonce  string `json:"nonce,omitempty"`
	AtHash string `json:"at_hash,omitempty"` // Access Token hash
	CHash  string `json:"c_hash,omitempty"`  // Code hash

	// User information claims
	Name              string `json:"name,omitempty"`
	GivenName         string `json:"given_name,omitempty"`
	FamilyName        string `json:"family_name,omitempty"`
	MiddleName        string `json:"middle_name,omitempty"`
	Nickname          string `json:"nickname,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Profile           string `json:"profile,omitempty"`
	Picture           string `json:"picture,omitempty"`
	Website           string `json:"website,omitempty"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified,omitempty"`
	Gender            string `json:"gender,omitempty"`
	Birthdate         string `json:"birthdate,omitempty"`
	Zoneinfo          string `json:"zoneinfo,omitempty"`
	Locale            string `json:"locale,omitempty"`
	PhoneNumber       string `json:"phone_number,omitempty"`
	PhoneVerified     bool   `json:"phone_number_verified,omitempty"`

	// Address information
	Address *AddressClaim `json:"address,omitempty"`

	// Updated time
	UpdatedAt int64 `json:"updated_at,omitempty"`

	// Additional custom claims
	Extra map[string]interface{} `json:"extra,omitempty"`
}

// AddressClaim represents OIDC address claim structure
type AddressClaim struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

// DiscoveryDocument represents OIDC Discovery document
type DiscoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSEndpoint                      string   `json:"jwks_uri"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ClaimsSupported                   []string `json:"claims_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
}

// JSONWebKeySet represents a JSON Web Key Set
type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// JSONWebKey represents a JSON Web Key
type JSONWebKey struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Crv string `json:"crv,omitempty"`
}
