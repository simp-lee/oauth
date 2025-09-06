package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// TestUnifiedErrorHandling tests that the Config.ErrorHandler is properly used
// across all OAuth operations including encryption compatibility issues
func TestUnifiedErrorHandling(t *testing.T) {
	var capturedErrors []error
	errorHandler := func(err error) {
		capturedErrors = append(capturedErrors, err)
	}

	config := &Config{
		BaseURL:       "http://localhost:8080",
		CallbackPath:  "/auth/callback",
		EncryptionKey: "test-encryption-key-32-chars!",
		ErrorHandler:  errorHandler,
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("Failed to create service: %v", err)
	}
	defer service.Close()

	t.Run("EncryptingTokenSourceUsesServiceErrorHandler", func(t *testing.T) {
		// Reset captured errors
		capturedErrors = nil

		// Create a mock provider for testing
		provider := &MockProvider{
			name: "test",
			oauth2Config: &oauth2.Config{
				ClientID:     "test-client-id",
				ClientSecret: "test-client-secret",
				Endpoint: oauth2.Endpoint{
					AuthURL:  "https://example.com/auth",
					TokenURL: "https://example.com/token",
				},
			},
		}

		err = service.RegisterProvider(provider)
		if err != nil {
			t.Fatalf("Failed to register provider: %v", err)
		}

		// Create a token with extra fields
		token := &oauth2.Token{
			AccessToken:  "test-access-token",
			RefreshToken: "test-refresh-token",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour),
		}

		extraFields := map[string]any{
			"openid": "test-openid-value",
			"scope":  "read write",
		}
		token = token.WithExtra(extraFields)

		// Encrypt the token first (simulate the behavior from CompleteAuth)
		user := &User{Token: token}
		err = user.EncryptSensitiveFields(service.tokenEncryption)
		if err != nil {
			t.Fatalf("Failed to encrypt token: %v", err)
		}

		// Get TokenSource - this should create an EncryptingTokenSource
		tokenSource, err := service.GetTokenSource(context.Background(), "test", user.Token)
		if err != nil {
			t.Fatalf("Failed to get token source: %v", err)
		}

		// Verify it's an EncryptingTokenSource
		encryptingSource, ok := tokenSource.(*EncryptingTokenSource)
		if !ok {
			t.Fatal("Expected EncryptingTokenSource when encryption is enabled")
		}

		// Verify the error handler is set
		if encryptingSource.errorHandler == nil {
			t.Error("EncryptingTokenSource should have error handler from service config")
		}

		// Call Token() method - this should use the error handler for any encryption issues
		resultToken, err := encryptingSource.Token()
		if err != nil {
			t.Fatalf("Token() method failed: %v", err)
		}

		// Verify token was encrypted
		if resultToken.AccessToken == "test-access-token" {
			t.Error("Access token should be encrypted")
		}

		// Note: In normal operation with real encryption, no errors should be captured
		// The error handler is there for edge cases like oauth2 library compatibility issues
	})

	t.Run("ServiceErrorHandlerReceivesOAuthOperationErrors", func(t *testing.T) {
		// Reset captured errors
		capturedErrors = nil

		// This test verifies that OAuth operation errors (like cleanup failures)
		// are properly handled by the service error handler

		// Note: This is more of an integration test - the actual error handling
		// happens during real OAuth flows when cleanup operations might fail

		// For now, just verify the error handler is properly configured
		if service.errorHandler == nil {
			t.Error("Service should have error handler from config")
		}

		// Test the handleErrorWithContext method directly
		testErr := &MockError{message: "test cleanup failure"}
		service.handleErrorWithContext(testErr, "test-operation", "test-provider")

		if len(capturedErrors) != 1 {
			t.Errorf("Expected 1 captured error, got %d", len(capturedErrors))
		}

		if len(capturedErrors) > 0 {
			expectedMsg := "oauth operation 'test-operation' failed for provider 'test-provider'"
			if !contains(capturedErrors[0].Error(), expectedMsg) {
				t.Errorf("Error should contain context info, got: %v", capturedErrors[0])
			}
		}
	})
}

// MockProvider for testing
type MockProvider struct {
	name         string
	oauth2Config *oauth2.Config
}

func (m *MockProvider) Name() string {
	return m.name
}

func (m *MockProvider) OAuth2Config() *oauth2.Config {
	return m.oauth2Config
}

func (m *MockProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	return m.oauth2Config.AuthCodeURL(state, opts...)
}

func (m *MockProvider) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	return m.oauth2Config.TokenSource(ctx, token)
}

func (m *MockProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	return &User{
		Provider: m.name,
		UserID:   "test-user-id",
		Token:    token,
	}, nil
}

func (m *MockProvider) OIDCProvider() *oidc.Provider {
	return nil
}

func (m *MockProvider) ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error) {
	return nil, nil
}

// MockError for testing
type MockError struct {
	message string
}

func (e *MockError) Error() string {
	return e.message
}
