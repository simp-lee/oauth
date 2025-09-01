// Package oauth provides a clean, idiomatic OAuth 2.0 authentication library for Go.
// It supports multiple providers and configurable session storage, inspired by goth
// but designed for modern Go applications.
package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/simp-lee/oauth/sessionstore"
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
	// SessionKeyPrefix is the prefix for OAuth session keys in temporary storage
	SessionKeyPrefix = "oauth_session:"
)

// Service manages OAuth providers and authentication flows.
type Service struct {
	providers             map[string]Provider
	config                *Config
	httpClient            *http.Client
	tempStorage           sessionstore.Store
	tokenEncryption       TokenEncryption
	unregisteredProviders []string // Track providers that couldn't be auto-registered
	mu                    sync.RWMutex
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
		providers:             make(map[string]Provider),
		config:                config,
		httpClient:            httpClient,
		tempStorage:           tempStorage,
		tokenEncryption:       tokenEncryption,
		unregisteredProviders: make([]string, 0),
	}

	// Auto-register built-in providers if configured
	service.autoRegisterBuiltinProviders()

	// Enforce that all configured providers are registered (strict by default)
	// only when Config lists providers. If none listed, allow programmatic registration.
	if len(config.Providers) > 0 {
		if len(service.unregisteredProviders) > 0 {
			return nil, fmt.Errorf("%w: %v", ErrNoProvidersRegistered, service.unregisteredProviders)
		}
	}

	return service, nil
}

// BeginAuth starts the OAuth authentication process for the specified provider.
// It generates a secure state token, stores it temporarily, and returns the authorization URL.
func (s *Service) BeginAuth(ctx context.Context, providerName string) (string, error) {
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

	// Start OAuth flow with provider
	session, err := provider.BeginAuth(ctx, state)
	if err != nil {
		return "", fmt.Errorf("failed to begin auth with provider '%s': %w", providerName, err)
	}

	// Store state and session temporarily
	stateKey := StateKeyPrefix + state
	if err := s.tempStorage.Set(stateKey, providerName, s.config.StateTimeout); err != nil {
		return "", fmt.Errorf("failed to store state: %w", err)
	}

	sessionKey := SessionKeyPrefix + state
	if err := s.tempStorage.Set(sessionKey, session.Marshal(), s.config.StateTimeout); err != nil {
		// Clean up state if session storage fails
		s.tempStorage.Delete(stateKey)
		return "", fmt.Errorf("failed to store session: %w", err)
	}

	return session.GetAuthURL()
}

// CompleteAuth completes the OAuth authentication process by handling the callback.
// It validates the state token, exchanges the authorization code for tokens,
// and fetches user information.
func (s *Service) CompleteAuth(ctx context.Context, providerName string, params url.Values) (*User, error) {
	// Check for OAuth error parameters first
	if authErr := params.Get("error"); authErr != "" {
		errorDesc := params.Get("error_description")
		if errorDesc != "" {
			return nil, fmt.Errorf("oauth error %s: %s", authErr, errorDesc)
		}
		return nil, fmt.Errorf("oauth error: %s", authErr)
	}

	state := params.Get("state")
	if state == "" {
		return nil, ErrMissingState
	}

	// Check for authorization code
	if params.Get("code") == "" {
		return nil, ErrMissingCode
	}

	// Validate state and get provider
	stateKey := StateKeyPrefix + state
	storedProvider, exists, err := s.tempStorage.Get(stateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve state: %w", err)
	}
	if !exists {
		return nil, ErrInvalidState
	}

	if storedProvider != providerName {
		return nil, ErrProviderMismatch
	}

	// Get provider
	s.mu.RLock()
	provider, exists := s.providers[providerName]
	s.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("provider %q: %w", providerName, ErrProviderNotFound)
	}

	// Retrieve session
	sessionKey := SessionKeyPrefix + state
	sessionData, exists, err := s.tempStorage.Get(sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve session: %w", err)
	}
	if !exists {
		return nil, ErrSessionNotFound
	}

	// Clean up temporary storage
	defer func() {
		s.tempStorage.Delete(stateKey)
		s.tempStorage.Delete(sessionKey)
	}()

	// Unmarshal session
	session, err := provider.UnmarshalSession(sessionData)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}

	// Authorize session (exchange code for tokens)
	_, err = session.Authorize(ctx, provider, params)
	if err != nil {
		return nil, fmt.Errorf("failed to authorize session: %w", err)
	}

	// Fetch user information
	user, err := provider.FetchUser(ctx, session)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user: %w", err)
	}

	// Encrypt sensitive user data before returning
	if err := user.EncryptSensitiveFields(s.tokenEncryption); err != nil {
		return nil, fmt.Errorf("failed to encrypt user tokens: %w", err)
	}

	return user, nil
}

// RefreshToken refreshes an access token using the refresh token.
// The refreshToken parameter should be provided in its encrypted form if encryption is enabled.
func (s *Service) RefreshToken(ctx context.Context, providerName, refreshToken string) (*Token, error) {
	s.mu.RLock()
	provider, exists := s.providers[providerName]
	s.mu.RUnlock()

	if !exists {
		return nil, ErrProviderNotFound
	}

	// Decrypt the refresh token before use
	decryptedRefreshToken := refreshToken
	if s.tokenEncryption != nil {
		var err error
		decryptedRefreshToken, err = s.tokenEncryption.Decrypt(refreshToken)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt refresh token: %w", err)
		}
	}

	// Get new token from provider
	newToken, err := provider.RefreshToken(ctx, decryptedRefreshToken)
	if err != nil {
		return nil, err
	}

	// Ensure ExpiresAt is populated if only ExpiresIn is set
	if newToken != nil && newToken.ExpiresAt == nil && newToken.ExpiresIn > 0 {
		expires := time.Now().Add(time.Duration(newToken.ExpiresIn) * time.Second)
		newToken.ExpiresAt = &expires
	}

	// Encrypt the new token before returning
	if err := newToken.EncryptSensitiveFields(s.tokenEncryption); err != nil {
		return nil, fmt.Errorf("failed to encrypt new token: %w", err)
	}

	return newToken, nil
}

// RegisterProvider registers a custom OAuth provider.
func (s *Service) RegisterProvider(name string, provider Provider) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.providers[name]; exists {
		return ErrDuplicateProviderName
	}

	// Set callback URL for the provider
	callbackURL := s.buildCallbackURL(name)
	provider.SetCallbackURL(callbackURL)

	// Inject shared HTTP client when supported
	if aware, ok := provider.(HTTPClientAware); ok {
		aware.SetHTTPClient(s.httpClient)
	}

	s.providers[name] = provider
	return nil
}

// GetProviders returns a list of all registered provider names.
func (s *Service) GetProviders() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	providers := make([]string, 0, len(s.providers))
	for name := range s.providers {
		providers = append(providers, name)
	}
	return providers
}

// GetUnregisteredProviders returns providers from config that could not be auto-registered.
func (s *Service) GetUnregisteredProviders() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.unregisteredProviders))
	copy(out, s.unregisteredProviders)
	return out
}

// GetProvider returns a specific provider by name.
func (s *Service) GetProvider(name string) (Provider, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	provider, exists := s.providers[name]
	return provider, exists
}

// IsEncryptionEnabled returns whether token encryption is enabled.
func (s *Service) IsEncryptionEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.tokenEncryption.(*NoOpTokenEncryption)
	return !ok
}

// DecryptUserTokens decrypts the tokens in a User object. This is useful
// when you need to use the actual token values (e.g., for API calls).
func (s *Service) DecryptUserTokens(user *User) error {
	if user == nil {
		return fmt.Errorf("user cannot be nil")
	}

	// Decrypt in place for immediate use
	return user.DecryptSensitiveFields(s.tokenEncryption)
}

// DecryptToken decrypts the tokens in a Token object.
func (s *Service) DecryptToken(token *Token) error {
	if token == nil {
		return fmt.Errorf("token cannot be nil")
	}

	return token.DecryptSensitiveFields(s.tokenEncryption)
}

// Close closes the service and cleans up resources.
func (s *Service) Close() error {
	if s.tempStorage != nil {
		return s.tempStorage.Close()
	}
	return nil
}

// generateState generates a cryptographically secure state token.
func (s *Service) generateState() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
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

	// Parse base URL
	u, err := url.Parse(baseURL)
	if err != nil {
		// Fallback: sanitize inputs and build manually
		return s.buildCallbackURLFallback(baseURL, callbackPath, providerName)
	}

	// Validate parsed URL has required components
	if u.Scheme == "" || u.Host == "" {
		return s.buildCallbackURLFallback(baseURL, callbackPath, providerName)
	}

	// Use url.JoinPath to safely build the callback URL
	joined, err := url.JoinPath(u.String(), callbackPath, providerName)
	if err != nil {
		return s.buildCallbackURLFallback(baseURL, callbackPath, providerName)
	}

	return joined
}

// buildCallbackURLFallback provides a fallback URL construction method.
func (s *Service) buildCallbackURLFallback(baseURL, callbackPath, providerName string) string {
	// Sanitize provider name to prevent path traversal
	cleanProvider := url.PathEscape(providerName)

	// Ensure callback path starts with /
	if !strings.HasPrefix(callbackPath, "/") {
		callbackPath = "/" + callbackPath
	}

	// Remove trailing slash from base URL
	baseURL = strings.TrimRight(baseURL, "/")

	return fmt.Sprintf("%s%s/%s", baseURL, callbackPath, cleanProvider)
}
