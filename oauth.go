// Package oauth provides a clean, idiomatic OAuth 2.0 authentication library for Go.
// It supports multiple providers and configurable session storage, designed for modern Go applications.
// Built on top of golang.org/x/oauth2 and github.com/coreos/go-oidc.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/simp-lee/oauth/sessionstore"
	"golang.org/x/oauth2"
	"golang.org/x/sync/errgroup"
)

const (
	// DefaultStateTimeout is the default timeout for OAuth state parameters
	DefaultStateTimeout = 10 * time.Minute
	// DefaultHTTPTimeout is the default HTTP request timeout
	DefaultHTTPTimeout = 30 * time.Second
	// DefaultCallbackPath is the default OAuth callback path
	DefaultCallbackPath = "/auth/callback"
	// StateKeyPrefix is the prefix for OAuth state keys in temporary storage
	StateKeyPrefix = "oauth_state:"
	// PKCEKeyPrefix is the prefix for PKCE code verifier keys in temporary storage
	PKCEKeyPrefix = "oauth_pkce:"
	// NonceKeyPrefix is the prefix for OIDC nonce keys in temporary storage
	NonceKeyPrefix = "oauth_nonce:"
)

// Service manages OAuth providers and authentication flows.
type Service struct {
	providers       map[string]Provider
	config          *Config
	httpClient      *http.Client
	tempStorage     sessionstore.Store
	tokenEncryption TokenEncryption
	errorHandler    func(error)
	closed          bool // indicates if the service has been closed
	mu              sync.RWMutex
}

// Config holds OAuth service configuration.
type Config struct {
	BaseURL          string                    `json:"base_url"`
	CallbackPath     string                    `json:"callback_path"`
	Providers        map[string]ProviderConfig `json:"providers"`
	StateTimeout     time.Duration             `json:"state_timeout"`
	HTTPTimeout      time.Duration             `json:"http_timeout"`
	HTTPClient       *http.Client              `json:"-"`                           // Custom HTTP client, takes precedence over HTTPTimeout
	EncryptionKey    string                    `json:"encryption_key,omitempty"`    // Key for token encryption
	EnableEncryption bool                      `json:"enable_encryption,omitempty"` // Whether to encrypt tokens
	ErrorHandler     func(error)               `json:"-"`                           // Optional error callback for non-fatal errors
	InitContext      context.Context           `json:"-"`                           // Context for provider initialization (OIDC discovery etc.)
	EnablePKCE       bool                      `json:"enable_pkce,omitempty"`       // Whether to use PKCE for enhanced security
}

// NewService creates a new OAuth service.
// The optional storage parameter allows using custom session storage.
// If not provided, in-memory storage will be used.
//
// Usage:
//
//	service, err := oauth.NewService(config)           // Uses default memory storage
//	service, err := oauth.NewService(config, storage)  // Uses custom storage
func NewService(config *Config, storage ...sessionstore.Store) (*Service, error) {
	// Validate configuration
	if err := ValidateConfig(config); err != nil {
		return nil, fmt.Errorf("invalid OAuth config: %w", err)
	}

	var tempStorage sessionstore.Store
	if len(storage) > 0 && storage[0] != nil {
		tempStorage = storage[0]
	}

	// Use memory storage as default if no temp storage provided
	if tempStorage == nil {
		tempStorage = sessionstore.NewMemory()
	}

	// Initialize HTTP client
	var httpClient *http.Client
	if config.HTTPClient != nil {
		httpClient = config.HTTPClient
	} else {
		timeout := config.HTTPTimeout
		if timeout == 0 {
			timeout = DefaultHTTPTimeout
		}
		httpClient = &http.Client{
			Timeout: timeout,
		}
	}

	// Initialize token encryption
	var tokenEncryption TokenEncryption
	if config.EnableEncryption && config.EncryptionKey != "" {
		tokenEncryption = NewAESTokenEncryptionFromString(config.EncryptionKey)
	} else {
		tokenEncryption = NewNoOpTokenEncryption()
	}

	service := &Service{
		providers:       make(map[string]Provider),
		config:          config,
		httpClient:      httpClient,
		tempStorage:     tempStorage,
		tokenEncryption: tokenEncryption,
		errorHandler:    config.ErrorHandler,
	}

	// Auto-register built-in providers if configured
	service.autoRegisterBuiltinProviders()

	return service, nil
}

// withHTTPClient injects the service's HTTP client into the context for oauth2 usage.
func (s *Service) withHTTPClient(ctx context.Context) context.Context {
	if s.httpClient == nil {
		return ctx
	}
	// Only inject if not already present
	if ctx.Value(oauth2.HTTPClient) == nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, s.httpClient)
	}
	return ctx
}

// checkClosed checks if the service has been closed and returns an error if so.
func (s *Service) checkClosed() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrServiceClosed
	}
	return nil
}

// handleErrorWithContext calls the error handler with additional context information.
func (s *Service) handleErrorWithContext(err error, operation, provider string) {
	if s.errorHandler != nil {
		contextualErr := fmt.Errorf("oauth operation '%s' failed for provider '%s': %w", operation, provider, err)
		s.errorHandler(contextualErr)
	}
}

// BeginAuth starts the OAuth authentication process for the specified provider.
// It generates a secure state token and returns the authorization URL.
func (s *Service) BeginAuth(ctx context.Context, providerName string) (string, error) {
	if err := s.checkClosed(); err != nil {
		return "", err
	}

	s.mu.RLock()
	provider, exists := s.providers[providerName]
	s.mu.RUnlock()

	if !exists {
		return "", ErrProviderNotFound
	}

	// Generate secure state token
	state, err := s.generateState()
	if err != nil {
		return "", fmt.Errorf("failed to generate state: %w", err)
	}

	// Store state temporarily
	stateKey := StateKeyPrefix + state
	if err := s.tempStorage.Set(stateKey, providerName, s.config.StateTimeout); err != nil {
		return "", fmt.Errorf("failed to store state: %w", err)
	}

	// Get OAuth2 config and prepare auth URL options
	oauth2Config := provider.OAuth2Config()
	authOptions := []oauth2.AuthCodeOption{oauth2.AccessTypeOffline}

	// Generate and store nonce for OIDC providers
	var nonce string
	if provider.OIDCProvider() != nil {
		var err error
		nonce, err = s.generateNonce()
		if err != nil {
			return "", fmt.Errorf("failed to generate nonce: %w", err)
		}

		// Store nonce
		nonceKey := NonceKeyPrefix + state
		if err := s.tempStorage.Set(nonceKey, nonce, s.config.StateTimeout); err != nil {
			return "", fmt.Errorf("failed to store nonce: %w", err)
		}

		// Add nonce to auth request
		authOptions = append(authOptions, oauth2.SetAuthURLParam("nonce", nonce))
	}

	// Generate PKCE parameters if enabled
	if s.config.EnablePKCE {
		codeVerifier, codeChallenge, err := s.generatePKCE()
		if err != nil {
			return "", fmt.Errorf("failed to generate PKCE parameters: %w", err)
		}

		// Store code verifier
		pkceKey := PKCEKeyPrefix + state
		if err := s.tempStorage.Set(pkceKey, codeVerifier, s.config.StateTimeout); err != nil {
			return "", fmt.Errorf("failed to store PKCE code verifier: %w", err)
		}

		// Add PKCE parameters to auth URL
		authOptions = append(authOptions,
			oauth2.SetAuthURLParam("code_challenge", codeChallenge),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		)
	}

	authURL := oauth2Config.AuthCodeURL(state, authOptions...)

	return authURL, nil
}

// CompleteAuth completes the OAuth authentication process by handling the callback.
// It validates the state token, exchanges the authorization code for tokens,
// and fetches user information. The provider is determined from the state parameter.
func (s *Service) CompleteAuth(ctx context.Context, params url.Values) (*User, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}

	// Check for OAuth error parameters first
	if authErr := params.Get("error"); authErr != "" {
		errorDesc := params.Get("error_description")
		errorURI := params.Get("error_uri")
		if errorDesc != "" {
			if errorURI != "" {
				return nil, fmt.Errorf("oauth error %s: %s (see %s)", authErr, errorDesc, errorURI)
			}
			return nil, fmt.Errorf("oauth error %s: %s", authErr, errorDesc)
		}
		return nil, fmt.Errorf("oauth error: %s", authErr)
	}

	state := params.Get("state")
	if state == "" {
		return nil, ErrMissingState
	}

	// Check for authorization code
	code := params.Get("code")
	if code == "" {
		return nil, ErrMissingCode
	}

	// Validate state and get provider
	stateKey := StateKeyPrefix + state
	providerName, exists, err := s.tempStorage.Get(stateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve state: %w", err)
	}
	if !exists {
		return nil, ErrInvalidState
	}

	// Clean up state (log but don't fail on delete errors)
	if err := s.tempStorage.Delete(stateKey); err != nil {
		s.handleErrorWithContext(err, "cleanup-state", providerName)
	}

	// Get provider
	s.mu.RLock()
	provider, exists := s.providers[providerName]
	s.mu.RUnlock()

	if !exists {
		return nil, ErrProviderNotFound
	}

	// Prepare token exchange options
	var exchangeOptions []oauth2.AuthCodeOption

	// Handle PKCE if enabled
	if s.config.EnablePKCE {
		pkceKey := PKCEKeyPrefix + state
		codeVerifier, exists, err := s.tempStorage.Get(pkceKey)
		if err != nil {
			return nil, fmt.Errorf("failed to retrieve PKCE code verifier: %w", err)
		}
		if exists {
			exchangeOptions = append(exchangeOptions, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
			// Clean up code verifier (log but don't fail on delete errors)
			if err := s.tempStorage.Delete(pkceKey); err != nil {
				s.handleErrorWithContext(err, "cleanup-pkce", providerName)
			}
		}
		// If PKCE is enabled but no code verifier found, continue anyway
		// as some providers might not require PKCE
	} // Exchange code for token
	ctx = s.withHTTPClient(ctx)
	oauth2Config := provider.OAuth2Config()
	token, err := oauth2Config.Exchange(ctx, code, exchangeOptions...)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code for token: %w", err)
	}

	// Fetch user information
	user, err := provider.FetchUser(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user: %w", err)
	}

	// Validate nonce for OIDC providers
	if provider.OIDCProvider() != nil && user.IDToken != "" {
		nonceKey := NonceKeyPrefix + state
		expectedNonce, exists, err := s.tempStorage.Get(nonceKey)
		if err != nil {
			s.handleErrorWithContext(err, "retrieve-nonce", providerName)
		} else if exists {
			// Use ValidateIDToken which already does proper verification
			idToken, err := provider.ValidateIDToken(ctx, user.IDToken)
			if err != nil {
				return nil, fmt.Errorf("ID token validation failed: %w", err)
			}

			// Extract and verify nonce manually since go-oidc doesn't support nonce in Config
			var claims struct {
				Nonce string `json:"nonce"`
			}
			if err := idToken.Claims(&claims); err != nil {
				return nil, fmt.Errorf("failed to extract nonce from ID token: %w", err)
			}

			if claims.Nonce != expectedNonce {
				return nil, fmt.Errorf("nonce validation failed: expected %s, got %s", expectedNonce, claims.Nonce)
			}

			// Clean up nonce
			if err := s.tempStorage.Delete(nonceKey); err != nil {
				s.handleErrorWithContext(err, "cleanup-nonce", providerName)
			}
		}
	}

	// Set provider name
	user.Provider = providerName

	// Encrypt sensitive fields if enabled
	if err := user.EncryptSensitiveFields(s.tokenEncryption); err != nil {
		return nil, fmt.Errorf("failed to encrypt user data: %w", err)
	}

	return user, nil
}

// RegisterProvider registers a provider with the service.
func (s *Service) RegisterProvider(provider Provider) error {
	if err := s.checkClosed(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	name := provider.Name()
	if _, exists := s.providers[name]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateProviderName, name)
	}

	// Set callback URL in oauth2 config
	oauth2Config := provider.OAuth2Config()
	if oauth2Config.RedirectURL == "" {
		oauth2Config.RedirectURL = s.buildCallbackURL(name)
	}

	s.providers[name] = provider
	return nil
}

// GetProvider returns a registered provider by name.
func (s *Service) GetProvider(name string) (Provider, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	provider, exists := s.providers[name]
	return provider, exists
}

// ListProviders returns a list of registered provider names.
func (s *Service) ListProviders() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	names := make([]string, 0, len(s.providers))
	for name := range s.providers {
		names = append(names, name)
	}
	return names
}

// Close closes the service and cleans up resources.
// It attempts to close all closeable resources and aggregates any errors using errors.Join.
func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil // Already closed
	}

	var errs []error

	// Close temp storage if it implements io.Closer
	if closer, ok := s.tempStorage.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close temp storage: %w", err))
		}
	}

	// Close providers if they implement io.Closer
	for name, provider := range s.providers {
		if closer, ok := provider.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, fmt.Errorf("failed to close provider '%s': %w", name, err))
			}
		}
	}

	// Clear references to help GC
	s.providers = nil
	s.tempStorage = nil
	s.httpClient = nil

	// Mark as closed
	s.closed = true

	// Return aggregated errors using errors.Join for better error handling
	return errors.Join(errs...)
}

// IsEncryptionEnabled returns whether token encryption is enabled.
func (s *Service) IsEncryptionEnabled() bool {
	return s.config.EnableEncryption
}

// generateState generates a secure random state string.
func (s *Service) generateState() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// generateNonce generates a secure random nonce string for OIDC.
func (s *Service) generateNonce() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// generatePKCE generates PKCE code verifier and challenge
func (s *Service) generatePKCE() (codeVerifier, codeChallenge string, err error) {
	// Generate 43-byte random code verifier (resulting in 58 characters after base64url encoding)
	// This is within the RFC 7636 recommended range of 43-128 characters
	b := make([]byte, 43)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("failed to generate PKCE code verifier: %w", err)
	}
	codeVerifier = base64.RawURLEncoding.EncodeToString(b)

	// Generate SHA256 hash of code verifier for code challenge
	hash := sha256.Sum256([]byte(codeVerifier))
	codeChallenge = base64.RawURLEncoding.EncodeToString(hash[:])

	return codeVerifier, codeChallenge, nil
}

// buildCallbackURL builds the callback URL for a provider.
func (s *Service) buildCallbackURL(providerName string) string {
	baseURL := s.config.BaseURL
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}

	callbackPath := s.config.CallbackPath
	if callbackPath == "" {
		callbackPath = DefaultCallbackPath
	}

	// Remove trailing slash from base URL
	baseURL = strings.TrimRight(baseURL, "/")

	// Ensure callback path starts with /
	if !strings.HasPrefix(callbackPath, "/") {
		callbackPath = "/" + callbackPath
	}

	// Replace '/' with '_' in provider name to avoid path confusion
	cleanProvider := strings.ReplaceAll(providerName, "/", "_")
	cleanProvider = url.PathEscape(cleanProvider)

	// Use path.Join for safer path construction
	fullPath := path.Join(callbackPath, cleanProvider)
	if !strings.HasPrefix(fullPath, "/") {
		fullPath = "/" + fullPath
	}

	return baseURL + fullPath
}

// autoRegisterBuiltinProviders automatically registers providers based on configuration.
// Uses limited concurrency for OIDC discovery to avoid overwhelming external services.
func (s *Service) autoRegisterBuiltinProviders() {
	// Use configured context or background with timeout for initialization
	ctx := s.config.InitContext
	if ctx == nil {
		// Use background context with timeout to prevent indefinite blocking during OIDC discovery
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
	}

	// For better performance with multiple OIDC providers, use limited concurrency
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(3) // Limit concurrent OIDC discovery requests

	for name, config := range s.config.Providers {
		// Capture loop variables
		name, config := name, config

		g.Go(func() error {
			// Set the instance name if not already set
			providerConfig := config
			if providerConfig.Name == "" {
				providerConfig.Name = name
			}

			// Only set provider type if it's not already specified
			// This allows for custom instance names while preserving actual provider types
			if providerConfig.Type == "" {
				providerConfig.Type = name
			}

			// Set redirect URL if not set
			if providerConfig.RedirectURL == "" {
				providerConfig.RedirectURL = s.buildCallbackURL(name)
			}

			// Try to create and register the provider
			if provider, err := CreateProvider(ctx, providerConfig); err != nil {
				// Use error handler for non-fatal provider registration failures
				s.handleErrorWithContext(err, "auto-register", name)
			} else if err := s.RegisterProvider(provider); err != nil {
				s.handleErrorWithContext(err, "auto-register", name)
			}
			return nil // Don't fail the entire group on individual provider errors
		})
	}

	// Wait for all providers to complete registration
	// Errors are handled individually via handleErrorWithContext
	_ = g.Wait()
}
