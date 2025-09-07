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
	"strings"
	"sync"
	"time"

	"github.com/simp-lee/oauth/sessionstore"
	"golang.org/x/oauth2"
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

// EncryptingTokenSource wraps a TokenSource and automatically encrypts tokens after refresh.
// This is used internally when GetTokenSource() is called with encryption enabled.
//
// Purpose: Provides a unified interface for automatic token encryption during OAuth2 refresh flows.
// All encryption logic is handled by the standard User.EncryptSensitiveFields() method to ensure
// consistency across the codebase.
//
// Error Handling: Uses the same ErrorHandler as the parent Service to handle non-fatal
// encryption compatibility issues (e.g., oauth2 library structure changes).
//
// Context Management: Respects context timeouts and cancellation for token refresh operations.
//
// The encryption implementation safely handles already-encrypted tokens by checking
// for the "enc:v1:" prefix to avoid double-encryption.
type EncryptingTokenSource struct {
	oauth2.TokenSource
	encryption   TokenEncryption
	errorHandler func(error)   // Optional error handler for non-fatal encryption issues
	httpTimeout  time.Duration // Timeout for token refresh operations
}

// Token returns a token, encrypting sensitive fields after refresh if necessary.
// It respects context timeouts and cancellation from the underlying TokenSource.
func (ets *EncryptingTokenSource) Token() (*oauth2.Token, error) {
	token, err := ets.TokenSource.Token()
	if err != nil {
		return nil, err
	}

	// Create a temporary User object to leverage the unified encryption logic
	tempUser := &User{Token: token}

	// Use the standard encryption method to ensure consistency
	if err := tempUser.encryptSensitiveFields(ets.encryption, ets.errorHandler); err != nil {
		return nil, fmt.Errorf("failed to encrypt token fields: %w", err)
	}

	return tempUser.Token, nil
}

// Config holds OAuth service configuration.
type Config struct {
	BaseURL        string        `json:"base_url"`
	CallbackPath   string        `json:"callback_path"`
	StateTimeout   time.Duration `json:"state_timeout"`
	HTTPTimeout    time.Duration `json:"http_timeout"`
	HTTPClient     *http.Client  `json:"-"`                         // Custom HTTP client, takes precedence over HTTPTimeout
	EncryptionKey  string        `json:"encryption_key,omitempty"`  // Key for token encryption (if provided, encryption is enabled)
	ErrorHandler   func(error)   `json:"-"`                         // Optional error callback for non-fatal errors (OAuth operations and encryption compatibility issues)
	EnablePKCE     bool          `json:"enable_pkce,omitempty"`     // Whether to use PKCE for enhanced security
	RequestOffline bool          `json:"request_offline,omitempty"` // Whether to request offline access by default
}

// Validate validates the OAuth configuration and sets defaults where appropriate.
func (c *Config) Validate() error {
	if c == nil {
		return NewConfigError("config", "cannot be nil")
	}

	// BaseURL can be empty for development/testing scenarios
	// buildCallbackURL will handle localhost fallback
	if c.BaseURL != "" {
		// Validate BaseURL format if provided
		parsedURL, err := url.Parse(c.BaseURL)
		if err != nil {
			return NewConfigError("base_url", fmt.Sprintf("invalid URL format: %v", err))
		}

		// Check that parsed URL has a scheme and host
		if parsedURL.Scheme == "" || parsedURL.Host == "" {
			return NewConfigError("base_url", "must be a valid absolute URL with scheme and host")
		}
	}

	if c.CallbackPath == "" {
		c.CallbackPath = DefaultCallbackPath
	}

	// Validate CallbackPath format
	if !strings.HasPrefix(c.CallbackPath, "/") {
		return NewConfigError("callback_path", "must start with '/'")
	}

	// Check for path traversal patterns
	if strings.Contains(c.CallbackPath, "..") {
		return NewConfigError("callback_path", "cannot contain '..' for security reasons")
	}

	// Ensure it's a clean path
	if cleanPath := strings.TrimSpace(c.CallbackPath); cleanPath != c.CallbackPath {
		return NewConfigError("callback_path", "cannot contain leading or trailing whitespace")
	}

	// Validate encryption configuration
	if c.EncryptionKey != "" {
		keyLen := len(c.EncryptionKey)
		if keyLen < 16 {
			return NewConfigError("encryption_key", "must be at least 16 characters long for security")
		}
		if keyLen < 32 {
			// Log a warning but don't fail - we'll hash it to 32 bytes
			// Consider adding a logger interface to the service in the future
		}
	}

	// Set default timeout if not specified
	if c.StateTimeout == 0 {
		c.StateTimeout = DefaultStateTimeout
	}

	// Set default HTTP timeout if not specified and no custom client provided
	if c.HTTPTimeout == 0 && c.HTTPClient == nil {
		c.HTTPTimeout = DefaultHTTPTimeout
	}

	return nil
}

// DefaultConfig returns a default OAuth configuration suitable for development.
// BaseURL must be set according to your application's actual URL.
func DefaultConfig(baseURL string) *Config {
	return &Config{
		BaseURL:      baseURL,
		CallbackPath: DefaultCallbackPath,
		StateTimeout: DefaultStateTimeout,
		HTTPTimeout:  DefaultHTTPTimeout,
		// EncryptionKey empty means no encryption
	}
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
	if err := config.Validate(); err != nil {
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
	if config.EncryptionKey != "" {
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

	return service, nil
}

// applyContext creates a properly configured context for OAuth operations.
// This method ensures consistent context handling across all service methods:
// 1. Applies default timeout if context has no deadline
// 2. Injects the service's HTTP client for oauth2 operations
// 3. Returns context and cancel function for proper resource management
//
// Usage pattern for all public service methods:
//
//	ctx, cancel := s.applyContext(ctx)
//	defer cancel()
func (s *Service) applyContext(ctx context.Context) (context.Context, context.CancelFunc) {
	var cancel context.CancelFunc = func() {} // No-op cancel by default

	// Apply default timeout if context doesn't have a deadline
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && s.config.HTTPTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, s.config.HTTPTimeout)
	}

	// Inject HTTP client for oauth2 operations
	if s.httpClient != nil && ctx.Value(oauth2.HTTPClient) == nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, s.httpClient)
	}

	return ctx, cancel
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
	state, err := s.generateRandomToken()
	if err != nil {
		return "", fmt.Errorf("failed to generate state: %w", err)
	}

	// Store state temporarily
	stateKey := StateKeyPrefix + state
	if err := s.tempStorage.Set(stateKey, providerName, s.config.StateTimeout); err != nil {
		return "", fmt.Errorf("failed to store state: %w", err)
	}

	// Prepare auth URL options
	var authOptions []oauth2.AuthCodeOption

	// Only request offline access if explicitly configured
	if s.config.RequestOffline {
		authOptions = append(authOptions, oauth2.AccessTypeOffline)
	}

	// Generate and store nonce for OIDC providers
	var nonce string
	if provider.OIDCProvider() != nil {
		var err error
		nonce, err = s.generateRandomToken()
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

	authURL := provider.AuthCodeURL(state, authOptions...)

	return authURL, nil
}

// CompleteAuth completes the OAuth authentication process by handling the callback.
// It validates the state token, exchanges the authorization code for tokens,
// and fetches user information. The provider is determined from the state parameter.
func (s *Service) CompleteAuth(ctx context.Context, params url.Values) (*User, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}

	// Apply consistent context configuration for all OAuth operations
	ctx, cancel := s.applyContext(ctx)
	defer cancel()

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
		if !exists {
			// PKCE is explicitly enabled but code verifier is missing - this is a security violation
			// Treat as hard error to prevent PKCE bypass attacks or storage failures
			return nil, fmt.Errorf("PKCE is enabled but code verifier not found for state %s - potential security violation or storage failure", state)
		}

		exchangeOptions = append(exchangeOptions, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
		// Clean up code verifier (log but don't fail on delete errors)
		if err := s.tempStorage.Delete(pkceKey); err != nil {
			s.handleErrorWithContext(err, "cleanup-pkce", providerName)
		}
	}

	// Exchange code for token (context already has timeout and HTTP client configured)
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
			// For OIDC, storage errors during nonce validation are critical
			return nil, fmt.Errorf("failed to retrieve nonce for validation: %w", err)
		} else if !exists {
			// For OIDC, missing nonce is a security issue
			return nil, fmt.Errorf("nonce not found for OIDC validation - possible replay attack")
		} else {
			// Ensure nonce cleanup even if validation fails
			defer func() {
				if err := s.tempStorage.Delete(nonceKey); err != nil {
					s.handleErrorWithContext(err, "cleanup-nonce", providerName)
				}
			}()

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
		}
	}

	// Set provider name
	user.Provider = providerName

	// Encrypt sensitive fields if enabled
	if err := user.encryptSensitiveFields(s.tokenEncryption, s.errorHandler); err != nil {
		return nil, fmt.Errorf("failed to encrypt user data: %w", err)
	}

	return user, nil
}

// RegisterProvider registers a provider with the service.
func (s *Service) RegisterProvider(provider Provider) error {
	if provider == nil {
		return fmt.Errorf("provider cannot be nil")
	}

	if err := s.checkClosed(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	name := provider.Name()
	if _, exists := s.providers[name]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateProviderName, name)
	}

	// Set callback URL if not already configured
	oauth2Config := provider.OAuth2Config()
	if oauth2Config.RedirectURL == "" {
		oauth2Config.RedirectURL = s.buildCallbackURL(name)
	} else {
		// User provided a custom RedirectURL - validate consistency
		s.validateRedirectURLConsistency(name, oauth2Config.RedirectURL)
	}

	s.providers[name] = provider
	return nil
}

// GetProvider returns a registered provider by name.
// Returns (provider, true, nil) if provider exists,
// (nil, false, nil) if provider is not registered,
// (nil, false, ErrServiceClosed) if service is closed.
func (s *Service) GetProvider(name string) (Provider, bool, error) {
	if err := s.checkClosed(); err != nil {
		return nil, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	provider, exists := s.providers[name]
	return provider, exists, nil
}

// ListProviders returns a list of registered provider names.
func (s *Service) ListProviders() []string {
	if err := s.checkClosed(); err != nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	names := make([]string, 0, len(s.providers))
	for name := range s.providers {
		names = append(names, name)
	}
	return names
}

// GetTokenSource returns the appropriate TokenSource for a provider.
//
// Encryption behavior (improved design):
//   - If encryption is enabled and a token is provided, it MUST be encrypted (from CompleteAuth())
//   - Enforces strict decryption: if decryption fails, returns an error instead of guessing
//   - Always returns an EncryptingTokenSource when encryption is enabled to ensure
//     consistent encryption of refreshed tokens
//   - This eliminates the "try + tolerate failure" ambiguous state and ensures clear
//     encryption contract: encrypted input → decrypted for provider → encrypted output
func (s *Service) GetTokenSource(ctx context.Context, providerName string, token *oauth2.Token) (oauth2.TokenSource, error) {
	if err := s.checkClosed(); err != nil {
		return nil, err
	}

	provider, exists, err := s.GetProvider(providerName)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrProviderNotFound
	}

	// Apply consistent context configuration for token operations
	ctx, cancel := s.applyContext(ctx)
	defer cancel()

	// If encryption is enabled, enforce strict decryption of input tokens
	var tokenForProvider *oauth2.Token = token
	if s.IsEncryptionEnabled() && token != nil {
		// Create a temporary User object to leverage the unified decryption logic
		tempUser := &User{Token: token}
		if err := tempUser.decryptSensitiveFields(s.tokenEncryption, s.errorHandler); err != nil {
			// Strict enforcement: if decryption fails, the token format is invalid
			return nil, fmt.Errorf("token decryption failed - input token must be encrypted when encryption is enabled: %w", err)
		}
		tokenForProvider = tempUser.Token
	}

	tokenSource := provider.TokenSource(ctx, tokenForProvider)

	// Automatically wrap with EncryptingTokenSource if encryption is enabled
	if s.IsEncryptionEnabled() {
		return &EncryptingTokenSource{
			TokenSource:  tokenSource,
			encryption:   s.tokenEncryption,
			errorHandler: s.errorHandler,
			httpTimeout:  s.config.HTTPTimeout,
		}, nil
	}

	return tokenSource, nil
}

// SetTokenEncryption updates the token encryption strategy at runtime.
// This allows changing encryption settings after service initialization.
func (s *Service) SetTokenEncryption(encryption TokenEncryption) error {
	if err := s.checkClosed(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if encryption == nil {
		encryption = NewNoOpTokenEncryption()
	}

	s.tokenEncryption = encryption
	return nil
}

// Close closes the service and cleans up resources.
// It attempts to close all closeable resources and aggregates any errors using errors.Join.
func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil // Already closed
	}

	// Mark as closed immediately to prevent new operations
	s.closed = true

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

	// Don't clear references to avoid data races - let GC handle them naturally
	// The closed flag is sufficient to prevent further operations

	// Return aggregated errors using errors.Join for better error handling
	return errors.Join(errs...)
}

// IsEncryptionEnabled returns whether token encryption is enabled.
// This checks the actual encryption implementation in use, not just the config key.
func (s *Service) IsEncryptionEnabled() bool {
	if err := s.checkClosed(); err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Check if current encryption is not NoOpTokenEncryption
	_, isNoOp := s.tokenEncryption.(*NoOpTokenEncryption)
	return !isNoOp
}

// GetTokenEncryption returns the token encryption instance for manual encryption/decryption.
func (s *Service) GetTokenEncryption() TokenEncryption {
	if err := s.checkClosed(); err != nil {
		return NewNoOpTokenEncryption()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tokenEncryption
}

// generateRandomToken generates a secure random token string for OAuth purposes.
// Used for state, nonce, and other security tokens.
func (s *Service) generateRandomToken() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// generatePKCE generates PKCE code verifier and challenge
func (s *Service) generatePKCE() (codeVerifier, codeChallenge string, err error) {
	return generatePKCE()
}

// generatePKCE generates PKCE code verifier and challenge (extracted for testing)
func generatePKCE() (codeVerifier, codeChallenge string, err error) {
	// Generate 64 bytes of random data for code verifier
	// This produces 86 characters after base64 URL encoding, well within RFC 7636 range [43-128]
	const verifierBytes = 64

	b := make([]byte, verifierBytes)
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

	// Replace '/' with '_' in provider name to avoid path confusion, then escape
	cleanProvider := strings.ReplaceAll(providerName, "/", "_")
	escapedProvider := url.PathEscape(cleanProvider)

	// Build the full URL explicitly to avoid path.Join complications with escaped characters
	return fmt.Sprintf("%s%s/%s", baseURL, callbackPath, escapedProvider)
}

// validateRedirectURLConsistency checks if user-provided RedirectURL follows expected patterns
// and logs warnings for potential configuration issues
func (s *Service) validateRedirectURLConsistency(providerName, userRedirectURL string) {
	expectedURL := s.buildCallbackURL(providerName)

	// If URLs match exactly, no issue
	if userRedirectURL == expectedURL {
		return
	}

	// Check if user RedirectURL at least uses the same base domain and callback path
	expectedBaseURL := s.config.BaseURL
	if expectedBaseURL == "" {
		expectedBaseURL = "http://localhost:8080"
	}

	expectedCallbackPath := s.config.CallbackPath
	if expectedCallbackPath == "" {
		expectedCallbackPath = DefaultCallbackPath
	}

	// Log warning about URL mismatch for debugging
	if s.config.ErrorHandler != nil {
		warningMsg := fmt.Sprintf("oauth: provider '%s' uses custom RedirectURL '%s' instead of expected pattern '%s'. Ensure this URL is correctly configured in your OAuth provider settings",
			providerName, userRedirectURL, expectedURL)

		// Create a non-fatal warning (not an actual error)
		s.config.ErrorHandler(fmt.Errorf("warning: %s", warningMsg))
	}
}
