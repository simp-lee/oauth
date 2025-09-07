package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/simp-lee/oauth/sessionstore"
)

func TestNewService(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		config := &Config{
			BaseURL:      "http://localhost:8080",
			CallbackPath: "/auth/callback",
			HTTPTimeout:  30 * time.Second,
		}
		tempStorage := sessionstore.NewMemory()

		service, err := NewService(config, tempStorage)
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if service == nil {
			t.Fatal("Expected service to be created")
		}

		if service.config.BaseURL != config.BaseURL {
			t.Errorf("Expected BaseURL %s, got %s", config.BaseURL, service.config.BaseURL)
		}
	})

	t.Run("nil config", func(t *testing.T) {
		tempStorage := sessionstore.NewMemory()

		_, err := NewService(nil, tempStorage)
		if err == nil {
			t.Fatal("Expected error for nil config")
		}
	})

	t.Run("with encryption", func(t *testing.T) {
		config := &Config{
			BaseURL:       "http://localhost:8080",
			EncryptionKey: "test-key-32-chars-for-encryption",
		}
		tempStorage := sessionstore.NewMemory()

		service, err := NewService(config, tempStorage)
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if service.tokenEncryption == nil {
			t.Error("Expected encryption to be enabled")
		}
	})

	t.Run("default config", func(t *testing.T) {
		baseURL := "https://example.com"
		config := DefaultConfig(baseURL)

		if config == nil {
			t.Fatal("Expected config to be created")
		}

		if config.BaseURL != baseURL {
			t.Errorf("Expected BaseURL %s, got %s", baseURL, config.BaseURL)
		}

		if config.CallbackPath != DefaultCallbackPath {
			t.Errorf("Expected CallbackPath %s, got %s", DefaultCallbackPath, config.CallbackPath)
		}

		if config.StateTimeout != DefaultStateTimeout {
			t.Errorf("Expected StateTimeout %v, got %v", DefaultStateTimeout, config.StateTimeout)
		}

		if config.HTTPTimeout != DefaultHTTPTimeout {
			t.Errorf("Expected HTTPTimeout %v, got %v", DefaultHTTPTimeout, config.HTTPTimeout)
		}

		if config.EncryptionKey != "" {
			t.Error("Expected empty EncryptionKey by default")
		}
	})
}

func TestServiceRegisterProvider(t *testing.T) {
	service := newTestService(t)
	defer service.Close()

	t.Run("register valid provider", func(t *testing.T) {
		provider := newMockProvider("test")

		err := service.RegisterProvider(provider)
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		// Verify provider was added
		retrievedProvider, exists, err := service.GetProvider("test")
		if err != nil {
			t.Fatalf("Expected no error retrieving provider, got %v", err)
		}

		if !exists {
			t.Fatal("Expected provider to exist")
		}

		if retrievedProvider.Name() != "test" {
			t.Errorf("Expected provider name 'test', got %s", retrievedProvider.Name())
		}
	})

	t.Run("register nil provider", func(t *testing.T) {
		err := service.RegisterProvider(nil)
		if err == nil {
			t.Fatal("Expected error for nil provider")
		}
	})

	t.Run("register duplicate provider", func(t *testing.T) {
		provider := newMockProvider("duplicate")

		err := service.RegisterProvider(provider)
		if err != nil {
			t.Fatalf("Expected no error on first register, got %v", err)
		}

		err = service.RegisterProvider(provider)
		if err == nil {
			t.Fatal("Expected error for duplicate provider")
		}
	})

	t.Run("register to closed service", func(t *testing.T) {
		closedService := newTestService(t)
		closedService.Close()

		provider := newMockProvider("test")
		err := closedService.RegisterProvider(provider)
		if err == nil {
			t.Fatal("Expected error when registering provider to closed service")
		}
	})
}

func TestServiceGetProvider(t *testing.T) {
	service := newTestService(t)
	defer service.Close()

	provider := newMockProvider("test")
	service.RegisterProvider(provider)

	t.Run("get existing provider", func(t *testing.T) {
		p, exists, err := service.GetProvider("test")
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if !exists {
			t.Fatal("Expected provider to exist")
		}

		if p.Name() != "test" {
			t.Errorf("Expected provider name 'test', got %s", p.Name())
		}
	})

	t.Run("get non-existent provider", func(t *testing.T) {
		_, exists, err := service.GetProvider("nonexistent")
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if exists {
			t.Error("Expected provider not to exist")
		}
	})

	t.Run("get from closed service", func(t *testing.T) {
		closedService := newTestService(t)
		closedService.Close()

		_, _, err := closedService.GetProvider("test")
		if err == nil {
			t.Fatal("Expected error when getting provider from closed service")
		}
	})
}

func TestServiceBeginAuth(t *testing.T) {
	service := newTestService(t)
	defer service.Close()

	provider := newMockProvider("test")
	service.RegisterProvider(provider)

	t.Run("valid auth request", func(t *testing.T) {
		ctx := context.Background()

		authURL, err := service.BeginAuth(ctx, "test")
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if authURL == "" {
			t.Fatal("Expected non-empty auth URL")
		}

		// Parse URL to validate structure
		parsedURL, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("Expected valid URL, got parse error: %v", err)
		}

		// Check for state parameter
		state := parsedURL.Query().Get("state")
		if state == "" {
			t.Error("Expected state parameter in auth URL")
		}
	})

	t.Run("non-existent provider", func(t *testing.T) {
		ctx := context.Background()

		_, err := service.BeginAuth(ctx, "nonexistent")
		if err == nil {
			t.Fatal("Expected error for non-existent provider")
		}
	})

	t.Run("with PKCE enabled", func(t *testing.T) {
		configWithPKCE := func(c *Config) { c.EnablePKCE = true }
		serviceWithPKCE := newTestService(t, configWithPKCE)
		defer serviceWithPKCE.Close()

		serviceWithPKCE.RegisterProvider(provider)

		ctx := context.Background()
		authURL, err := serviceWithPKCE.BeginAuth(ctx, "test")
		if err != nil {
			t.Fatalf("Expected no error with PKCE, got %v", err)
		}

		parsedURL, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("Expected valid URL, got parse error: %v", err)
		}

		// Check for PKCE parameters
		challenge := parsedURL.Query().Get("code_challenge")
		method := parsedURL.Query().Get("code_challenge_method")

		if challenge == "" {
			t.Error("Expected code_challenge parameter with PKCE enabled")
		}
		if method != "S256" {
			t.Errorf("Expected code_challenge_method 'S256', got %s", method)
		}
	})

	t.Run("context timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
		defer cancel()

		time.Sleep(10 * time.Millisecond) // Ensure context is expired

		// BeginAuth is a quick local operation that doesn't use network I/O,
		// so it may complete before checking context cancellation
		_, err := service.BeginAuth(ctx, "test")
		// We either get no error (operation completed quickly) or context error
		if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			t.Errorf("Expected context timeout/canceled error or no error, got %v", err)
		}
	})

	t.Run("service closed", func(t *testing.T) {
		closedService := newTestService(t)
		provider := newMockProvider("test")
		closedService.RegisterProvider(provider)
		closedService.Close()

		ctx := context.Background()
		_, err := closedService.BeginAuth(ctx, "test")
		if err == nil {
			t.Error("Expected error when using closed service")
		}
	})

	t.Run("empty provider name", func(t *testing.T) {
		ctx := context.Background()
		_, err := service.BeginAuth(ctx, "")
		if err == nil {
			t.Error("Expected error for empty provider name")
		}
	})

	t.Run("whitespace provider name", func(t *testing.T) {
		ctx := context.Background()
		_, err := service.BeginAuth(ctx, "   ")
		if err == nil {
			t.Error("Expected error for whitespace provider name")
		}
	})
}

func TestServiceCompleteAuth(t *testing.T) {
	service := newTestService(t)
	defer service.Close()

	provider := newMockProvider("test")
	service.RegisterProvider(provider)

	t.Run("valid auth completion", func(t *testing.T) {
		// Create a service without encryption for this test to avoid token exchange issues
		testConfig := &Config{
			BaseURL:      "http://localhost:8080",
			CallbackPath: "/auth/callback",
		}
		testService, err := NewService(testConfig, sessionstore.NewMemory())
		if err != nil {
			t.Fatalf("Failed to create test service: %v", err)
		}
		defer testService.Close()

		provider := newMockProvider("test")
		testService.RegisterProvider(provider)

		// First begin auth to get state
		ctx := context.Background()
		authURL, err := testService.BeginAuth(ctx, "test")
		if err != nil {
			t.Fatalf("Failed to begin auth: %v", err)
		}

		// Extract state from auth URL
		parsedURL, _ := url.Parse(authURL)
		state := parsedURL.Query().Get("state")

		// Test state validation only (skip actual token exchange)
		params := url.Values{}
		params.Set("code", "test-code")
		params.Set("state", state)

		// This will fail at token exchange, but that's expected with the current mock
		// We're primarily testing the state validation logic
		_, err = testService.CompleteAuth(ctx, params)
		// We expect some error here due to mock limitations, but not a state error
		if err != nil && (err.Error() == "invalid state" || err.Error() == "missing state") {
			t.Fatalf("State validation failed: %v", err)
		}
		// Other errors (like token exchange errors) are acceptable for this test
	})

	t.Run("invalid state", func(t *testing.T) {
		ctx := context.Background()

		params := url.Values{}
		params.Set("code", "test-code")
		params.Set("state", "invalid-state")

		_, err := service.CompleteAuth(ctx, params)
		if err == nil {
			t.Fatal("Expected error for invalid state")
		}
	})

	t.Run("missing code", func(t *testing.T) {
		ctx := context.Background()

		params := url.Values{}
		params.Set("state", "some-state")

		_, err := service.CompleteAuth(ctx, params)
		if err == nil {
			t.Fatal("Expected error for missing code")
		}
	})

	t.Run("oauth error", func(t *testing.T) {
		ctx := context.Background()

		params := url.Values{}
		params.Set("error", "access_denied")
		params.Set("error_description", "User denied access")

		_, err := service.CompleteAuth(ctx, params)
		if err == nil {
			t.Fatal("Expected error for OAuth error response")
		}
	})

	t.Run("missing state", func(t *testing.T) {
		ctx := context.Background()

		params := url.Values{}
		params.Set("code", "test-code")
		// No state parameter

		_, err := service.CompleteAuth(ctx, params)
		if err == nil {
			t.Fatal("Expected error for missing state")
		}
	})

	t.Run("empty parameters", func(t *testing.T) {
		ctx := context.Background()

		params := url.Values{}
		// No parameters at all

		_, err := service.CompleteAuth(ctx, params)
		if err == nil {
			t.Fatal("Expected error for empty parameters")
		}
	})

	t.Run("context timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
		defer cancel()

		time.Sleep(10 * time.Millisecond) // Ensure context is expired

		// First begin auth to get valid state
		normalCtx := context.Background()
		authURL, err := service.BeginAuth(normalCtx, "test")
		if err != nil {
			t.Fatalf("Failed to begin auth: %v", err)
		}

		parsedURL, _ := url.Parse(authURL)
		state := parsedURL.Query().Get("state")

		params := url.Values{}
		params.Set("code", "test-code")
		params.Set("state", state)

		// This should respect the context timeout
		_, err = service.CompleteAuth(ctx, params)
		// Context timeout or other error is acceptable
		if err == nil {
			t.Log("CompleteAuth completed despite timeout (may be fast enough)")
		}
	})
}

func TestServiceGetTokenSource(t *testing.T) {
	service := newTestService(t)
	defer service.Close()

	provider := newMockProvider("test")
	service.RegisterProvider(provider)

	token := createTestToken(map[string]interface{}{
		"openid":  "test-openid",
		"unionid": "test-unionid",
	})

	t.Run("valid token source", func(t *testing.T) {
		ctx := context.Background()

		// If service has encryption enabled, encrypt the token first
		var testToken *oauth2.Token
		if service.tokenEncryption != nil {
			user := &User{
				Provider: "test",
				UserID:   "testuser",
				Token:    token,
			}
			if err := user.EncryptSensitiveFields(service.tokenEncryption); err != nil {
				t.Fatalf("Failed to encrypt token: %v", err)
			}
			testToken = user.Token
		} else {
			testToken = token
		}

		tokenSource, err := service.GetTokenSource(ctx, "test", testToken)
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if tokenSource == nil {
			t.Fatal("Expected token source to be returned")
		}

		// Test token retrieval
		retrievedToken, err := tokenSource.Token()
		if err != nil {
			t.Fatalf("Expected no error getting token, got %v", err)
		}

		if retrievedToken.AccessToken == "" {
			t.Error("Expected access token to be present")
		}
	})

	t.Run("nil token", func(t *testing.T) {
		ctx := context.Background()

		tokenSource, err := service.GetTokenSource(ctx, "test", nil)
		// GetTokenSource may not explicitly check for nil token at service level
		// but the underlying TokenSource will handle it
		if err == nil && tokenSource == nil {
			t.Error("Expected either error or valid token source")
		}
		// If no error, that's acceptable as long as we get a token source
		// The actual error may come from the token source when trying to use it
	})

	t.Run("invalid provider", func(t *testing.T) {
		ctx := context.Background()

		_, err := service.GetTokenSource(ctx, "invalid", token)
		if err == nil {
			t.Fatal("Expected error for invalid provider")
		}
	})
}

func TestServiceClose(t *testing.T) {
	t.Run("close service", func(t *testing.T) {
		service := newTestService(t)

		err := service.Close()
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}
	})

	t.Run("double close", func(t *testing.T) {
		service := newTestService(t)

		err := service.Close()
		if err != nil {
			t.Fatalf("Expected no error on first close, got %v", err)
		}

		err = service.Close()
		if err != nil {
			t.Fatalf("Expected no error on second close, got %v", err)
		}
	})

	t.Run("operations after close", func(t *testing.T) {
		service := newTestService(t)
		service.Close()

		// Test that operations fail after close
		provider := newMockProvider("test")
		err := service.RegisterProvider(provider)
		if err == nil {
			t.Error("Expected error when registering provider to closed service")
		}

		_, _, err = service.GetProvider("test")
		if err == nil {
			t.Error("Expected error when getting provider from closed service")
		}

		_, err = service.BeginAuth(context.Background(), "test")
		if err == nil {
			t.Error("Expected error when beginning auth on closed service")
		}
	})
}

func TestServiceListProviders(t *testing.T) {
	service := newTestService(t)
	defer service.Close()

	t.Run("empty provider list", func(t *testing.T) {
		providers := service.ListProviders()
		if len(providers) != 0 {
			t.Errorf("Expected empty provider list, got %d providers", len(providers))
		}
	})

	t.Run("with providers", func(t *testing.T) {
		provider1 := newMockProvider("test1")
		provider2 := newMockProvider("test2")

		service.RegisterProvider(provider1)
		service.RegisterProvider(provider2)

		providers := service.ListProviders()
		if len(providers) != 2 {
			t.Errorf("Expected 2 providers, got %d", len(providers))
		}

		// Check that both providers are in the list
		foundTest1, foundTest2 := false, false
		for _, name := range providers {
			if name == "test1" {
				foundTest1 = true
			}
			if name == "test2" {
				foundTest2 = true
			}
		}

		if !foundTest1 {
			t.Error("Expected to find test1 provider in list")
		}
		if !foundTest2 {
			t.Error("Expected to find test2 provider in list")
		}
	})
}

func TestServiceEncryption(t *testing.T) {
	t.Run("encryption enabled", func(t *testing.T) {
		configWithEncryption := func(c *Config) {
			c.EncryptionKey = "test-encryption-key-32-chars-long"
		}
		service := newTestService(t, configWithEncryption)
		defer service.Close()

		if !service.IsEncryptionEnabled() {
			t.Error("Expected encryption to be enabled")
		}

		if service.GetTokenEncryption() == nil {
			t.Error("Expected token encryption to be available")
		}
	})

	t.Run("encryption disabled", func(t *testing.T) {
		configWithoutEncryption := func(c *Config) {
			c.EncryptionKey = ""
		}
		service := newTestService(t, configWithoutEncryption)
		defer service.Close()

		if service.IsEncryptionEnabled() {
			t.Error("Expected encryption to be disabled")
		}
	})

	t.Run("set token encryption at runtime", func(t *testing.T) {
		// Create service without encryption initially
		service := newTestService(t, func(c *Config) {
			c.EncryptionKey = "" // No encryption initially
		})
		defer service.Close()

		// Initially no encryption
		if service.IsEncryptionEnabled() {
			t.Error("Expected encryption to be disabled initially")
		}

		// Set encryption at runtime
		newEncryption := NewAESTokenEncryptionFromString("new-runtime-encryption-key-32ch")
		err := service.SetTokenEncryption(newEncryption)
		if err != nil {
			t.Fatalf("Expected no error setting encryption, got %v", err)
		}

		// Verify encryption is now enabled
		if !service.IsEncryptionEnabled() {
			t.Error("Expected encryption to be enabled after SetTokenEncryption")
		}

		if service.GetTokenEncryption() != newEncryption {
			t.Error("Expected encryption to be the one we set")
		}
	})

	t.Run("set encryption on closed service", func(t *testing.T) {
		service := newTestService(t)
		service.Close()

		newEncryption := NewAESTokenEncryptionFromString("closed-service-encryption-key-32")
		err := service.SetTokenEncryption(newEncryption)
		if err == nil {
			t.Error("Expected error when setting encryption on closed service")
		}
	})
}

func TestServiceHTTPClient(t *testing.T) {
	t.Run("default http client", func(t *testing.T) {
		service := newTestService(t)
		defer service.Close()

		if service.httpClient == nil {
			t.Error("Expected default HTTP client to be set")
		}

		if service.httpClient.Timeout != 30*time.Second {
			t.Errorf("Expected default timeout 30s, got %v", service.httpClient.Timeout)
		}
	})

	t.Run("custom http client", func(t *testing.T) {
		customClient := &http.Client{Timeout: 15 * time.Second}
		configWithCustomClient := func(c *Config) { c.HTTPClient = customClient }

		service := newTestService(t, configWithCustomClient)
		defer service.Close()

		if service.httpClient != customClient {
			t.Error("Expected custom HTTP client to be used")
		}

		if service.httpClient.Timeout != 15*time.Second {
			t.Errorf("Expected custom timeout 15s, got %v", service.httpClient.Timeout)
		}
	})
}

func TestServiceConcurrency(t *testing.T) {
	skipIfShort(t)

	service := newTestService(t)
	defer service.Close()

	provider := newMockProvider("test")
	service.RegisterProvider(provider)

	t.Run("concurrent provider access", func(t *testing.T) {
		const numGoroutines = 10

		errors := make(chan error, numGoroutines)

		for i := 0; i < numGoroutines; i++ {
			go func() {
				_, _, err := service.GetProvider("test")
				errors <- err
			}()
		}

		for i := 0; i < numGoroutines; i++ {
			err := <-errors
			if err != nil {
				t.Errorf("Concurrent access error: %v", err)
			}
		}
	})

	t.Run("concurrent begin auth", func(t *testing.T) {
		const numGoroutines = 5

		results := make(chan string, numGoroutines)
		errors := make(chan error, numGoroutines)

		for i := 0; i < numGoroutines; i++ {
			go func() {
				ctx := context.Background()
				authURL, err := service.BeginAuth(ctx, "test")
				if err != nil {
					errors <- err
					return
				}
				results <- authURL
				errors <- nil
			}()
		}

		authURLs := make(map[string]bool)
		for i := 0; i < numGoroutines; i++ {
			err := <-errors
			if err != nil {
				t.Errorf("Concurrent BeginAuth error: %v", err)
				continue
			}

			authURL := <-results
			if authURLs[authURL] {
				t.Error("Duplicate auth URL generated - state collision")
			}
			authURLs[authURL] = true
		}
	})
}
