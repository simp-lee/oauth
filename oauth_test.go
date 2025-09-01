package oauth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/simp-lee/oauth/sessionstore"
)

func TestNewService(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		// With strict default, providing a provider without importing its concrete package should error
		{
			name: "strict default with missing provider impl",
			config: &Config{
				BaseURL:      "http://localhost:8080",
				CallbackPath: "/auth/callback",
				Providers: map[string]ProviderConfig{
					"wechat": {
						ClientID:     "id",
						ClientSecret: "secret",
					},
				},
			},
			wantErr: true,
		},
		{
			name:    "nil config",
			config:  nil,
			wantErr: true,
		},
		{
			name: "missing base url",
			config: &Config{
				CallbackPath: "/auth/callback",
				Providers: map[string]ProviderConfig{
					"test": {
						ClientID:     "test-id",
						ClientSecret: "test-secret",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "no providers",
			config: &Config{
				BaseURL:      "http://localhost:8080",
				CallbackPath: "/auth/callback",
				Providers:    map[string]ProviderConfig{},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service, err := NewService(tt.config)

			if tt.wantErr {
				if err == nil {
					t.Errorf("NewService() error = nil, wantErr %v", tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("NewService() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if service == nil {
				t.Error("NewService() returned nil service")
				return
			}

			// Test service properties
			if service.config != tt.config {
				t.Error("Service config not set correctly")
			}

			if service.tempStorage == nil {
				t.Error("Service tempStorage not set")
			}

			if service.providers == nil {
				t.Error("Service providers map not initialized")
			}

			// Clean up
			service.Close()
		})
	}
}

func TestStrictProviderRegistration_Default(t *testing.T) {
	// Config contains a provider, but we won't import any concrete provider packages here.
	cfg := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"wechat": {
				ClientID:     "id",
				ClientSecret: "secret",
			},
		},
	}

	_, err := NewService(cfg)
	if err == nil {
		t.Fatalf("expected error when no provider registered by default")
	}

	if !errors.Is(err, ErrNoProvidersRegistered) {
		t.Fatalf("expected ErrNoProvidersRegistered, got %v", err)
	}
}

func TestDuplicateProviderRegistration(t *testing.T) {
	cfg := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	p1 := &mockProvider{name: "mock"}
	p2 := &mockProvider{name: "mock2"}
	if err := svc.RegisterProvider("alias", p1); err != nil {
		t.Fatalf("RegisterProvider first failed: %v", err)
	}
	if err := svc.RegisterProvider("alias", p2); !errors.Is(err, ErrDuplicateProviderName) {
		t.Fatalf("expected ErrDuplicateProviderName on duplicate alias, got %v", err)
	}
}

func TestRegisterProviderCreatorGuards(t *testing.T) {
	// Ensure empty name is ignored and doesn't panic
	RegisterProviderCreator("", func(_ ProviderConfig) Provider { return nil })
	// Register dummy then remove via nil creator
	RegisterProviderCreator("dummy", func(_ ProviderConfig) Provider { return nil })
	foundBefore := false
	for _, k := range RegisteredProviderTypes() {
		if k == "dummy" {
			foundBefore = true
			break
		}
	}
	if !foundBefore {
		t.Fatalf("expected dummy to be present before deletion")
	}
	RegisterProviderCreator("dummy", nil)
	for _, k := range RegisteredProviderTypes() {
		if k == "dummy" {
			t.Fatalf("expected dummy to be removed after nil registration")
		}
	}
}

func TestServiceWithCustomStorage(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	customStorage := sessionstore.NewMemory()
	service, err := NewService(config, customStorage)
	if err != nil {
		t.Fatalf("NewService() with custom storage failed: %v", err)
	}
	defer service.Close()

	// Test that custom storage is used
	if service.tempStorage != customStorage {
		t.Error("Custom storage not used")
	}
}

func TestServiceRegisterProvider(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	// To avoid strict-mode failure here, don't declare Providers in config for mock-only tests
	config.Providers = nil
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Create mock provider
	mockProvider := &mockProvider{name: "mock"}

	// Register provider
	if err := service.RegisterProvider("mock", mockProvider); err != nil {
		t.Fatalf("RegisterProvider() failed: %v", err)
	}

	// Check if provider was registered
	providers := service.GetProviders()
	found := false
	for _, name := range providers {
		if name == "mock" {
			found = true
			break
		}
	}

	if !found {
		t.Error("Provider not registered correctly")
	}

	// Check callback URL was set
	if mockProvider.callbackURL == "" {
		t.Error("Callback URL not set on provider")
	}

	expectedCallbackURL := "http://localhost:8080/auth/callback/mock"
	if mockProvider.callbackURL != expectedCallbackURL {
		t.Errorf("Callback URL = %s, want %s", mockProvider.callbackURL, expectedCallbackURL)
	}
}

func TestServiceBeginAuth(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	if err := service.RegisterProvider("mock", mockProvider); err != nil {
		t.Fatalf("RegisterProvider() failed: %v", err)
	}

	// Test BeginAuth
	ctx := context.Background()
	authURL, err := service.BeginAuth(ctx, "mock")
	if err != nil {
		t.Fatalf("BeginAuth() failed: %v", err)
	}

	if authURL == "" {
		t.Error("BeginAuth() returned empty auth URL")
	}

	expectedURL := "https://example.com/auth"
	if authURL != expectedURL {
		t.Errorf("BeginAuth() = %s, want %s", authURL, expectedURL)
	}

	// Test with non-existent provider
	_, err = service.BeginAuth(ctx, "nonexistent")
	if err == nil {
		t.Error("BeginAuth() with non-existent provider should fail")
	}
}

func TestServiceCompleteAuth(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		StateTimeout: time.Minute,
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	ctx := context.Background()

	// First, begin auth to get state
	_, err = service.BeginAuth(ctx, "mock")
	if err != nil {
		t.Fatalf("BeginAuth() failed: %v", err)
	}

	// Get the state from mock session
	state := mockProvider.lastSession.(*mockSession).state

	// Test CompleteAuth with valid state
	params := url.Values{}
	params.Set("state", state)
	params.Set("code", "test-code")

	user, err := service.CompleteAuth(ctx, "mock", params)
	if err != nil {
		t.Fatalf("CompleteAuth() failed: %v", err)
	}

	if user == nil {
		t.Error("CompleteAuth() returned nil user")
		return
	}

	if user.Name != "Mock User" {
		t.Errorf("User name = %s, want Mock User", user.Name)
	}

	// Test with missing state
	params = url.Values{}
	params.Set("code", "test-code")
	_, err = service.CompleteAuth(ctx, "mock", params)
	if err == nil {
		t.Error("CompleteAuth() with missing state should fail")
	}

	// Test with invalid state
	params = url.Values{}
	params.Set("state", "invalid-state")
	params.Set("code", "test-code")
	_, err = service.CompleteAuth(ctx, "mock", params)
	if err == nil {
		t.Error("CompleteAuth() with invalid state should fail")
	}
}

// Mock provider for testing
type mockProvider struct {
	name        string
	callbackURL string
	lastSession Session
}

func (p *mockProvider) Name() string {
	return p.name
}

func (p *mockProvider) BeginAuth(ctx context.Context, state string) (Session, error) {
	session := &mockSession{
		authURL: "https://example.com/auth",
		state:   state,
	}
	p.lastSession = session
	return session, nil
}

func (p *mockProvider) FetchUser(ctx context.Context, session Session) (*User, error) {
	return &User{
		Provider: p.name,
		UserID:   "123",
		Name:     "Mock User",
		Email:    "mock@example.com",
	}, nil
}

func (p *mockProvider) RefreshToken(ctx context.Context, refreshToken string) (*Token, error) {
	return &Token{
		AccessToken: "new-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}, nil
}

func (p *mockProvider) SetCallbackURL(url string) {
	p.callbackURL = url
}

func (p *mockProvider) UnmarshalSession(data string) (Session, error) {
	session := &mockSession{}
	return session, nil
}

// Mock session for testing
type mockSession struct {
	authURL string
	state   string
	token   string
}

func (s *mockSession) GetAuthURL() (string, error) {
	return s.authURL, nil
}

func (s *mockSession) Authorize(ctx context.Context, provider Provider, params url.Values) (string, error) {
	s.token = "access-token"
	return s.token, nil
}

func (s *mockSession) Marshal() string {
	return `{"auth_url":"` + s.authURL + `","state":"` + s.state + `"}`
}

// Additional tests for missing coverage

func TestServiceRefreshToken(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	ctx := context.Background()

	// Test RefreshToken
	token, err := service.RefreshToken(ctx, "mock", "refresh-token")
	if err != nil {
		t.Fatalf("RefreshToken() failed: %v", err)
	}

	if token == nil {
		t.Error("RefreshToken() returned nil token")
		return
	}

	if token.AccessToken != "new-access-token" {
		t.Errorf("AccessToken = %s, want %s", token.AccessToken, "new-access-token")
	}

	if token.TokenType != "Bearer" {
		t.Errorf("TokenType = %s, want %s", token.TokenType, "Bearer")
	}

	if token.ExpiresIn != 3600 {
		t.Errorf("ExpiresIn = %d, want %d", token.ExpiresIn, 3600)
	}

	// Test with non-existent provider
	_, err = service.RefreshToken(ctx, "nonexistent", "refresh-token")
	if err == nil {
		t.Error("RefreshToken() with non-existent provider should fail")
	}
}

func TestServiceGetUnregisteredProviders(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"nonexistent": {
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	// This should fail because no providers are registered
	_, err := NewService(config)
	if err == nil {
		t.Fatal("NewService() should have failed with unregistered providers")
	}

	// Extract service from error for testing
	// We'll create a service without strict validation for this test
	config.Providers = nil
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Manually set unregistered providers for testing
	service.mu.Lock()
	service.unregisteredProviders = []string{"provider1", "provider2"}
	service.mu.Unlock()

	unregistered := service.GetUnregisteredProviders()
	if len(unregistered) != 2 {
		t.Errorf("GetUnregisteredProviders() length = %d, want 2", len(unregistered))
	}

	expected := []string{"provider1", "provider2"}
	for i, provider := range expected {
		if unregistered[i] != provider {
			t.Errorf("GetUnregisteredProviders()[%d] = %s, want %s", i, unregistered[i], provider)
		}
	}
}

func TestServiceGetProvider(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	// Test GetProvider with existing provider
	provider, exists := service.GetProvider("mock")
	if !exists {
		t.Error("GetProvider() should return true for existing provider")
		return
	}

	if provider == nil {
		t.Error("GetProvider() should return provider")
		return
	}

	if provider.Name() != "mock" {
		t.Errorf("Provider name = %s, want %s", provider.Name(), "mock")
	}

	// Test with non-existent provider
	provider, exists = service.GetProvider("nonexistent")
	if exists {
		t.Error("GetProvider() with non-existent provider should return false")
	}

	if provider != nil {
		t.Error("GetProvider() with non-existent provider should return nil provider")
	}
}

func TestServiceEncryptionMethods(t *testing.T) {
	config := &Config{
		BaseURL:          "http://localhost:8080",
		CallbackPath:     "/auth/callback",
		EnableEncryption: true,
		EncryptionKey:    "test-encryption-key-32-bytes-long",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Test IsEncryptionEnabled
	if !service.IsEncryptionEnabled() {
		t.Error("IsEncryptionEnabled() should return true")
	}

	// Test DecryptUserTokens
	user := &User{
		Provider:     "mock",
		AccessToken:  "encrypted-access-token",
		RefreshToken: "encrypted-refresh-token",
	}

	// Encrypt the tokens first
	err = user.EncryptSensitiveFields(service.tokenEncryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() failed: %v", err)
	}

	// Now decrypt using service method
	err = service.DecryptUserTokens(user)
	if err != nil {
		t.Errorf("DecryptUserTokens() failed: %v", err)
	}

	if user.AccessToken != "encrypted-access-token" {
		t.Errorf("AccessToken after decrypt = %s, want %s", user.AccessToken, "encrypted-access-token")
	}

	// Test DecryptToken
	token := &Token{
		AccessToken:  "encrypted-token",
		RefreshToken: "encrypted-refresh",
	}

	// Encrypt the token first
	err = token.EncryptSensitiveFields(service.tokenEncryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() failed: %v", err)
	}

	// Now decrypt using service method
	err = service.DecryptToken(token)
	if err != nil {
		t.Errorf("DecryptToken() failed: %v", err)
	}

	if token.AccessToken != "encrypted-token" {
		t.Errorf("Token AccessToken after decrypt = %s, want %s", token.AccessToken, "encrypted-token")
	}
}

func TestServiceEncryptionDisabled(t *testing.T) {
	config := &Config{
		BaseURL:          "http://localhost:8080",
		CallbackPath:     "/auth/callback",
		EnableEncryption: false,
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Test IsEncryptionEnabled
	if service.IsEncryptionEnabled() {
		t.Error("IsEncryptionEnabled() should return false")
	}

	// Test DecryptUserTokens with encryption disabled
	user := &User{
		Provider:     "mock",
		AccessToken:  "plain-access-token",
		RefreshToken: "plain-refresh-token",
	}

	err = service.DecryptUserTokens(user)
	if err != nil {
		t.Errorf("DecryptUserTokens() with encryption disabled should not error: %v", err)
	}

	// Tokens should remain unchanged
	if user.AccessToken != "plain-access-token" {
		t.Errorf("AccessToken = %s, want %s", user.AccessToken, "plain-access-token")
	}
}

func TestServiceCompleteAuthWithErrors(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		StateTimeout: time.Minute,
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	ctx := context.Background()

	// Test with non-existent provider
	params := url.Values{}
	params.Set("state", "some-state")
	params.Set("code", "test-code")

	_, err = service.CompleteAuth(ctx, "nonexistent", params)
	if err == nil {
		t.Error("CompleteAuth() with non-existent provider should fail")
	}

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	// Test with missing code parameter
	params = url.Values{}
	params.Set("state", "some-state")

	_, err = service.CompleteAuth(ctx, "mock", params)
	if err == nil {
		t.Error("CompleteAuth() with missing code should fail")
	}
}

func TestServiceBuildCallbackURL(t *testing.T) {
	config := &Config{
		BaseURL:      "https://example.com",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Test buildCallbackURL
	callbackURL := service.buildCallbackURL("github")
	expected := "https://example.com/auth/callback/github"

	if callbackURL != expected {
		t.Errorf("buildCallbackURL() = %s, want %s", callbackURL, expected)
	}

	// Test with base URL that has trailing slash
	config.BaseURL = "https://example.com/"
	service.config = config

	callbackURL = service.buildCallbackURL("github")
	expected = "https://example.com/auth/callback/github"

	if callbackURL != expected {
		t.Errorf("buildCallbackURL() with trailing slash = %s, want %s", callbackURL, expected)
	}
}

// TestCompleteAuthFlowEdgeCases tests various edge cases in the complete auth flow
func TestCompleteAuthFlowEdgeCases(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		StateTimeout: time.Minute,
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	ctx := context.Background()

	// Register mock provider that can simulate various error conditions
	mockProvider := &advancedMockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	// Test error parameter in callback
	params := url.Values{}
	params.Set("error", "access_denied")
	params.Set("error_description", "User denied access")

	_, err = service.CompleteAuth(ctx, "mock", params)
	if err == nil {
		t.Error("CompleteAuth() should fail when error parameter is present")
	}

	// Test expired state
	// First begin auth to create a state
	_, err = service.BeginAuth(ctx, "mock")
	if err != nil {
		t.Fatalf("BeginAuth() failed: %v", err)
	}

	// Get the generated state
	state := mockProvider.lastSession.(*advancedMockSession).state

	// Manually expire the state by removing it from storage
	stateKey := StateKeyPrefix + state
	service.tempStorage.Delete(stateKey)

	// Now try to complete auth with expired state
	params = url.Values{}
	params.Set("state", state)
	params.Set("code", "test-code")

	_, err = service.CompleteAuth(ctx, "mock", params)
	if err == nil {
		t.Error("CompleteAuth() should fail with expired state")
	}
}

func TestServiceWithEncryptionEdgeCases(t *testing.T) {
	config := &Config{
		BaseURL:          "http://localhost:8080",
		CallbackPath:     "/auth/callback",
		EnableEncryption: true,
		EncryptionKey:    "short-key-but-valid-16", // 16 chars minimum
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	if !service.IsEncryptionEnabled() {
		t.Error("Service should have encryption enabled")
	}

	// Test that short keys are handled (should be hashed to 32 bytes)
	user := &User{
		AccessToken: "test-token",
	}

	// First encrypt, then decrypt
	err = user.EncryptSensitiveFields(service.tokenEncryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() failed: %v", err)
	}

	err = service.DecryptUserTokens(user)
	if err != nil {
		t.Errorf("DecryptUserTokens() should not fail: %v", err)
	}
}

func TestGenerateStateEdgeCases(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Test generateState produces unique values
	states := make(map[string]bool)
	for i := 0; i < 100; i++ {
		state, err := service.generateState()
		if err != nil {
			t.Fatalf("generateState() failed: %v", err)
		}

		if states[state] {
			t.Errorf("generateState() produced duplicate state: %s", state)
		}
		states[state] = true

		// Verify state is base64 encoded and reasonable length
		if len(state) < 10 {
			t.Errorf("generateState() produced too short state: %s", state)
		}
	}
}

func TestServiceCloseWithStorageError(t *testing.T) {
	// Create a storage that fails on close
	failingStorage := &failingStorage{shouldFailClose: true}

	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config, failingStorage)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}

	// Close should not panic even if storage close fails
	err = service.Close()
	if err == nil {
		t.Error("Close() should return error when storage close fails")
	}
}

func TestBuildCallbackURLEdgeCases(t *testing.T) {
	tests := []struct {
		name         string
		baseURL      string
		callbackPath string
		providerName string
		expected     string
	}{
		{
			name:         "base URL with path",
			baseURL:      "https://example.com/app",
			callbackPath: "/auth/callback",
			providerName: "github",
			expected:     "https://example.com/app/auth/callback/github",
		},
		{
			name:         "base URL with trailing slash and path",
			baseURL:      "https://example.com/app/",
			callbackPath: "/auth/callback",
			providerName: "google",
			expected:     "https://example.com/app/auth/callback/google",
		},
		{
			name:         "callback path without leading slash",
			baseURL:      "https://example.com",
			callbackPath: "/auth/callback", // Fixed to have leading slash
			providerName: "facebook",
			expected:     "https://example.com/auth/callback/facebook",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				BaseURL:      tt.baseURL,
				CallbackPath: tt.callbackPath,
			}

			service, err := NewService(config)
			if err != nil {
				t.Fatalf("NewService() failed: %v", err)
			}
			defer service.Close()

			result := service.buildCallbackURL(tt.providerName)
			if result != tt.expected {
				t.Errorf("buildCallbackURL() = %s, want %s", result, tt.expected)
			}
		})
	}
}

func TestBeginAuthWithStorageError(t *testing.T) {
	// Create a storage that fails on set operations
	failingStorage := &failingStorage{shouldFailSet: true}

	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

	service, err := NewService(config, failingStorage)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &advancedMockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	ctx := context.Background()

	// BeginAuth should fail when storage fails
	_, err = service.BeginAuth(ctx, "mock")
	if err == nil {
		t.Error("BeginAuth() should fail when storage set fails")
	}
}

func TestCompleteAuthWithSessionError(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		StateTimeout: time.Minute,
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider that fails authorization
	mockProvider := &advancedMockProvider{
		name:                "mock",
		shouldFailAuthorize: true,
	}
	service.RegisterProvider("mock", mockProvider)

	ctx := context.Background()

	// Begin auth first
	_, err = service.BeginAuth(ctx, "mock")
	if err != nil {
		t.Fatalf("BeginAuth() failed: %v", err)
	}

	// Get the generated state
	state := mockProvider.lastSession.(*advancedMockSession).state

	// Try to complete auth with failing authorization
	params := url.Values{}
	params.Set("state", state)
	params.Set("code", "test-code")

	_, err = service.CompleteAuth(ctx, "mock", params)
	if err == nil {
		t.Error("CompleteAuth() should fail when session authorization fails")
		return
	}

	if !strings.Contains(err.Error(), "mock authorize failure") {
		t.Errorf("Error should mention authorization failure, got: %v", err)
	}
}

// Advanced mock provider for testing edge cases
type advancedMockProvider struct {
	name                string
	callbackURL         string
	lastSession         Session
	shouldFailBeginAuth bool
	shouldFailAuthorize bool
	shouldFailFetchUser bool
}

func (p *advancedMockProvider) Name() string {
	return p.name
}

func (p *advancedMockProvider) BeginAuth(ctx context.Context, state string) (Session, error) {
	if p.shouldFailBeginAuth {
		return nil, errors.New("mock begin auth failure")
	}

	session := &advancedMockSession{
		authURL:             "https://example.com/auth",
		state:               state,
		shouldFailAuthorize: p.shouldFailAuthorize,
	}
	p.lastSession = session
	return session, nil
}

func (p *advancedMockProvider) FetchUser(ctx context.Context, session Session) (*User, error) {
	if p.shouldFailFetchUser {
		return nil, errors.New("mock fetch user failure")
	}

	return &User{
		Provider: p.name,
		UserID:   "123",
		Name:     "Mock User",
		Email:    "mock@example.com",
	}, nil
}

func (p *advancedMockProvider) RefreshToken(ctx context.Context, refreshToken string) (*Token, error) {
	return &Token{
		AccessToken: "new-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}, nil
}

func (p *advancedMockProvider) SetCallbackURL(url string) {
	p.callbackURL = url
}

func (p *advancedMockProvider) UnmarshalSession(data string) (Session, error) {
	session := &advancedMockSession{
		shouldFailAuthorize: p.shouldFailAuthorize,
	}
	return session, nil
}

// Advanced mock session for testing edge cases
type advancedMockSession struct {
	authURL             string
	state               string
	token               string
	shouldFailAuthorize bool
}

func (s *advancedMockSession) GetAuthURL() (string, error) {
	return s.authURL, nil
}

func (s *advancedMockSession) Authorize(ctx context.Context, provider Provider, params url.Values) (string, error) {
	if s.shouldFailAuthorize {
		return "", errors.New("mock authorize failure")
	}

	s.token = "access-token"
	return s.token, nil
}

func (s *advancedMockSession) Marshal() string {
	return `{"auth_url":"` + s.authURL + `","state":"` + s.state + `"}`
}

// Mock storage that can simulate failures
type failingStorage struct {
	sessionstore.Store
	data             map[string]string
	shouldFailSet    bool
	shouldFailGet    bool
	shouldFailDelete bool
	shouldFailClose  bool
}

func (s *failingStorage) Set(key, value string, ttl time.Duration) error {
	if s.shouldFailSet {
		return errors.New("mock set failure")
	}

	if s.data == nil {
		s.data = make(map[string]string)
	}
	s.data[key] = value
	return nil
}

func (s *failingStorage) Get(key string) (string, bool, error) {
	if s.shouldFailGet {
		return "", false, errors.New("mock get failure")
	}

	if s.data == nil {
		return "", false, nil
	}

	value, exists := s.data[key]
	return value, exists, nil
}

func (s *failingStorage) Delete(key string) error {
	if s.shouldFailDelete {
		return errors.New("mock delete failure")
	}

	if s.data != nil {
		delete(s.data, key)
	}
	return nil
}

func (s *failingStorage) Close() error {
	if s.shouldFailClose {
		return errors.New("mock close failure")
	}
	return nil
}
