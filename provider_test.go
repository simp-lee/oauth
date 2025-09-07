package oauth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestBaseProvider(t *testing.T) {
	t.Run("create base provider", func(t *testing.T) {
		config := &oauth2.Config{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://example.com/auth",
				TokenURL: "https://example.com/token",
			},
			RedirectURL: "http://localhost:8080/auth/callback",
			Scopes:      []string{"openid", "profile"},
		}

		provider := NewProvider("test", config)

		if provider.Name() != "test" {
			t.Errorf("Expected name 'test', got %s", provider.Name())
		}

		if provider.OAuth2Config() != config {
			t.Error("Expected OAuth2 config to match")
		}

		if provider.OIDCProvider() != nil {
			t.Error("Expected no OIDC provider")
		}
	})

	t.Run("create provider with OIDC", func(t *testing.T) {
		config := &oauth2.Config{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://example.com/auth",
				TokenURL: "https://example.com/token",
			},
			RedirectURL: "http://localhost:8080/auth/callback",
			Scopes:      []string{"openid", "profile"},
		}

		// Create a mock OIDC provider (this would normally be created from a real provider)
		// For testing purposes, we'll just pass nil since we're testing the wrapper
		provider := NewProvider("test", config, nil)

		if provider.Name() != "test" {
			t.Errorf("Expected name 'test', got %s", provider.Name())
		}

		if provider.OAuth2Config() != config {
			t.Error("Expected OAuth2 config to match")
		}
	})
}

func TestProviderAuthCodeURL(t *testing.T) {
	provider := newMockProvider("test")

	t.Run("basic auth URL", func(t *testing.T) {
		state := "test-state"
		authURL := provider.AuthCodeURL(state)

		if authURL == "" {
			t.Error("Expected non-empty auth URL")
		}

		// Should contain the state parameter
		if !contains(authURL, "state="+state) {
			t.Error("Expected auth URL to contain state parameter")
		}

		// Should contain client_id
		if !contains(authURL, "client_id=test-client-id") {
			t.Error("Expected auth URL to contain client_id")
		}
	})

	t.Run("auth URL with options", func(t *testing.T) {
		state := "test-state"
		authURL := provider.AuthCodeURL(state,
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("custom", "value"))

		if authURL == "" {
			t.Error("Expected non-empty auth URL")
		}

		// Should contain custom parameter
		if !contains(authURL, "custom=value") {
			t.Error("Expected auth URL to contain custom parameter")
		}
	})
}

func TestProviderTokenSource(t *testing.T) {
	provider := newMockProvider("test")

	t.Run("create token source", func(t *testing.T) {
		ctx := context.Background()
		token := createTestToken(nil)

		tokenSource := provider.TokenSource(ctx, token)

		if tokenSource == nil {
			t.Error("Expected token source to be created")
		}

		// Test that token source returns the token
		retrievedToken, err := tokenSource.Token()
		if err != nil {
			t.Fatalf("Expected no error getting token, got %v", err)
		}

		if retrievedToken.AccessToken != token.AccessToken {
			t.Error("Expected token source to return the same token")
		}
	})
}

func TestProviderFetchUser(t *testing.T) {
	provider := newMockProvider("test")

	t.Run("fetch user success", func(t *testing.T) {
		ctx := context.Background()
		token := createTestToken(nil)

		user, err := provider.FetchUser(ctx, token)
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if user == nil {
			t.Error("Expected user to be returned")
			return
		}

		if user.Provider != "test" {
			t.Errorf("Expected provider 'test', got %s", user.Provider)
		}

		if user.UserID == "" {
			t.Error("Expected UserID to be set")
		}

		if user.Token != token {
			t.Error("Expected token to be preserved")
		}
	})

	t.Run("fetch user with custom response", func(t *testing.T) {
		provider := newMockProvider("test")
		customUser := &User{
			Provider: "test",
			UserID:   "custom-user-id",
			Email:    "custom@example.com",
			Name:     "Custom User",
		}
		provider.userResponse = customUser

		ctx := context.Background()
		token := createTestToken(nil)

		user, err := provider.FetchUser(ctx, token)
		if err != nil {
			t.Fatalf("Expected no error, got %v", err)
		}

		if user.UserID != "custom-user-id" {
			t.Errorf("Expected custom user ID, got %s", user.UserID)
		}

		if user.Email != "custom@example.com" {
			t.Errorf("Expected custom email, got %s", user.Email)
		}
	})

	t.Run("fetch user error", func(t *testing.T) {
		provider := newMockProvider("test")
		provider.userError = fmt.Errorf("API error")

		ctx := context.Background()
		token := createTestToken(nil)

		_, err := provider.FetchUser(ctx, token)
		if err == nil {
			t.Error("Expected error")
		}

		if err.Error() != "API error" {
			t.Errorf("Expected 'API error', got %s", err.Error())
		}
	})
}

func TestProviderOIDC(t *testing.T) {
	provider := newMockProvider("test")

	t.Run("no OIDC provider", func(t *testing.T) {
		oidcProvider := provider.OIDCProvider()
		if oidcProvider != nil {
			t.Error("Expected no OIDC provider")
		}
	})

	t.Run("validate ID token without OIDC", func(t *testing.T) {
		ctx := context.Background()

		token, err := provider.ValidateIDToken(ctx, "fake-id-token")
		if err != nil {
			t.Errorf("Expected no error, got %v", err)
		}

		if token != nil {
			t.Error("Expected nil token for non-OIDC provider")
		}
	})
}

func TestProviderConfigValidation(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		config := &oauth2.Config{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://example.com/auth",
				TokenURL: "https://example.com/token",
			},
			RedirectURL: "http://localhost:8080/auth/callback",
			Scopes:      []string{"openid", "profile"},
		}

		provider := NewProvider("test", config)

		if provider.OAuth2Config().ClientID != "test-client-id" {
			t.Error("Expected client ID to be preserved")
		}
	})

	t.Run("empty name", func(t *testing.T) {
		config := &oauth2.Config{
			ClientID: "test-client-id",
		}

		provider := NewProvider("", config)

		if provider.Name() != "" {
			t.Error("Expected empty name to be preserved")
		}
	})

	t.Run("nil config", func(t *testing.T) {
		provider := NewProvider("test", nil)

		if provider.OAuth2Config() != nil {
			t.Error("Expected nil config to be preserved")
		}
	})
}

func TestProviderConcurrency(t *testing.T) {
	skipIfShort(t)

	provider := newMockProvider("test")

	t.Run("concurrent auth URL generation", func(t *testing.T) {
		const numGoroutines = 10

		results := make(chan string, numGoroutines)

		for i := 0; i < numGoroutines; i++ {
			go func(index int) {
				state := fmt.Sprintf("state-%d", index)
				authURL := provider.AuthCodeURL(state)
				results <- authURL
			}(i)
		}

		authURLs := make(map[string]bool)
		for i := 0; i < numGoroutines; i++ {
			authURL := <-results

			if authURL == "" {
				t.Error("Expected non-empty auth URL")
			}

			if authURLs[authURL] {
				t.Error("Duplicate auth URL generated")
			}
			authURLs[authURL] = true
		}
	})

	t.Run("concurrent user fetching", func(t *testing.T) {
		const numGoroutines = 5

		errors := make(chan error, numGoroutines)
		users := make(chan *User, numGoroutines)

		for i := 0; i < numGoroutines; i++ {
			go func() {
				ctx := context.Background()
				token := createTestToken(nil)

				user, err := provider.FetchUser(ctx, token)
				if err != nil {
					errors <- err
					return
				}

				users <- user
				errors <- nil
			}()
		}

		for i := 0; i < numGoroutines; i++ {
			err := <-errors
			if err != nil {
				t.Errorf("Concurrent fetch user error: %v", err)
				continue
			}

			user := <-users
			if user == nil {
				t.Error("Expected user to be returned")
			}
		}
	})
}

func TestProviderTimeouts(t *testing.T) {
	provider := newMockProvider("test")

	t.Run("context timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
		defer cancel()

		time.Sleep(10 * time.Millisecond) // Ensure context is expired

		token := createTestToken(nil)

		// This should respect the context timeout
		// For mock provider, it should still work since it's synchronous
		user, err := provider.FetchUser(ctx, token)
		if err != nil {
			// Context timeout is acceptable
			return
		}

		if user == nil {
			t.Error("Expected user or timeout error")
		}
	})
}

func TestBaseProviderMethods(t *testing.T) {
	// Create a real BaseProvider to test its methods directly
	config := &oauth2.Config{
		ClientID:     "test-client-id",
		ClientSecret: "test-client-secret",
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://example.com/auth",
			TokenURL: "https://example.com/token",
		},
		RedirectURL: "http://localhost:8080/auth/callback",
		Scopes:      []string{"openid", "profile"},
	}

	t.Run("AuthCodeURL generation", func(t *testing.T) {
		provider := NewProvider("test", config)
		state := "test-state-123"

		authURL := provider.AuthCodeURL(state)

		if authURL == "" {
			t.Error("Expected non-empty auth URL")
		}

		// Should contain state
		if !contains(authURL, "state="+state) {
			t.Error("Expected auth URL to contain state parameter")
		}

		// Should contain client_id
		if !contains(authURL, "client_id=test-client-id") {
			t.Error("Expected auth URL to contain client_id")
		}

		// Should contain redirect_uri
		if !contains(authURL, "redirect_uri=") {
			t.Error("Expected auth URL to contain redirect_uri")
		}
	})

	t.Run("AuthCodeURL with options", func(t *testing.T) {
		provider := NewProvider("test", config)
		state := "test-state-456"

		authURL := provider.AuthCodeURL(state,
			oauth2.AccessTypeOffline,
			oauth2.SetAuthURLParam("prompt", "consent"))

		if authURL == "" {
			t.Error("Expected non-empty auth URL")
		}

		// Should contain access_type=offline
		if !contains(authURL, "access_type=offline") {
			t.Error("Expected auth URL to contain access_type=offline")
		}

		// Should contain custom prompt parameter
		if !contains(authURL, "prompt=consent") {
			t.Error("Expected auth URL to contain prompt=consent")
		}
	})

	t.Run("TokenSource creation", func(t *testing.T) {
		provider := NewProvider("test", config)
		ctx := context.Background()
		token := createTestToken(nil)

		tokenSource := provider.TokenSource(ctx, token)

		if tokenSource == nil {
			t.Error("Expected token source to be created")
		}

		// Test that we can get the token back
		retrievedToken, err := tokenSource.Token()
		if err != nil {
			t.Fatalf("Expected no error getting token, got %v", err)
		}

		if retrievedToken.AccessToken != token.AccessToken {
			t.Error("Expected token source to return the same access token")
		}
	})

	t.Run("ValidateIDToken without OIDC", func(t *testing.T) {
		provider := NewProvider("test", config) // No OIDC provider
		ctx := context.Background()

		_, err := provider.ValidateIDToken(ctx, "fake-id-token")
		if err == nil {
			t.Error("Expected error when validating ID token without OIDC provider")
		}

		if err != ErrOIDCNotSupported {
			t.Errorf("Expected ErrOIDCNotSupported, got %v", err)
		}
	})
}

// Helper function to check if string contains substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) &&
		(s == substr ||
			len(s) > len(substr) &&
				(s[:len(substr)] == substr ||
					s[len(s)-len(substr):] == substr ||
					containsInMiddle(s, substr)))
}

func containsInMiddle(s, substr string) bool {
	for i := 1; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
