package providers

import (
	"context"
	"strings"
	"testing"

	oauth "github.com/simp-lee/oauth"
)

// TestErrorMessageConsistency verifies that error messages follow a consistent format
func TestErrorMessageConsistency(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name           string
		providerFunc   func() error
		expectedPrefix string
	}{
		{
			name: "OIDC provider error consistency",
			providerFunc: func() error {
				// This should fail because IssuerURL is empty
				_, err := NewOIDCProvider(ctx, oauth.ProviderConfig{
					Name:     "test-oidc",
					ClientID: "test-id",
				})
				return err
			},
			expectedPrefix: "oauth oidc:",
		},
		{
			name: "OIDC provider discovery error consistency",
			providerFunc: func() error {
				// This should fail because of invalid issuer URL
				_, err := NewOIDCProvider(ctx, oauth.ProviderConfig{
					Name:      "test-oidc",
					ClientID:  "test-id",
					IssuerURL: "invalid-url",
				})
				return err
			},
			expectedPrefix: "oauth oidc:",
		},
		{
			name: "Google provider error consistency",
			providerFunc: func() error {
				// This should fail due to network issues (invalid context)
				canceledCtx, cancel := context.WithCancel(ctx)
				cancel() // Cancel immediately
				_, err := NewGoogleProvider(canceledCtx, oauth.ProviderConfig{
					Name:     "test-google",
					ClientID: "test-id",
				})
				return err
			},
			expectedPrefix: "oauth google:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.providerFunc()
			if err == nil {
				t.Fatalf("Expected error, got nil")
			}

			errMsg := err.Error()
			if !strings.HasPrefix(errMsg, tt.expectedPrefix) {
				t.Errorf("Error message %q should start with %q", errMsg, tt.expectedPrefix)
			}

			// Verify the error message contains some descriptive content after the prefix
			if len(errMsg) <= len(tt.expectedPrefix)+1 {
				t.Errorf("Error message %q seems too short after prefix", errMsg)
			}
		})
	}
}

// TestErrorMessageFormat verifies that error messages follow the expected pattern
func TestErrorMessageFormat(t *testing.T) {
	// Test cases for format validation
	validFormats := []string{
		"oauth wechat: failed to get user info",
		"oauth github: failed to unmarshal user info",
		"oauth google: failed to validate ID token",
		"oauth oidc: issuer_url is required",
	}

	for _, msg := range validFormats {
		if !isValidErrorFormat(msg) {
			t.Errorf("Valid format %q should pass validation", msg)
		}
	}

	invalidFormats := []string{
		"failed to get user info",    // missing prefix
		"wechat api error: 40001",    // old format
		"google: failed to validate", // missing "oauth" prefix
	}

	for _, msg := range invalidFormats {
		if isValidErrorFormat(msg) {
			t.Errorf("Invalid format %q should fail validation", msg)
		}
	}
}

// isValidErrorFormat checks if an error message follows the expected format
func isValidErrorFormat(msg string) bool {
	// Expected format: "oauth <provider>: <description>"
	if !strings.HasPrefix(msg, "oauth ") {
		return false
	}

	// Check if there's a provider name followed by colon
	parts := strings.SplitN(msg, ": ", 2)
	if len(parts) != 2 {
		return false
	}

	// Check if provider part is valid (oauth <provider>)
	providerPart := parts[0]
	if !strings.HasPrefix(providerPart, "oauth ") {
		return false
	}

	// Check if there's actually a provider name
	providerName := strings.TrimPrefix(providerPart, "oauth ")
	if len(providerName) == 0 {
		return false
	}

	// Check if description is not empty
	description := parts[1]
	if len(description) == 0 {
		return false
	}

	return true
}
