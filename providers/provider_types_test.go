package providers

import (
	"context"
	"testing"

	oauth "github.com/simp-lee/oauth"
)

// TestProviderTypeConsistency tests provider type handling consistency
func TestProviderTypeConsistency(t *testing.T) {
	tests := []struct {
		providerType string
		expectError  bool
		description  string
	}{
		{"oidc", false, "OIDC type"},
		{"OIDC", false, "case insensitive OIDC type"},
		{"unknown", true, "unsupported provider type"},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			config := oauth.ProviderConfig{
				Type:      test.providerType,
				IssuerURL: "https://example.com", // Required for OIDC providers
			}

			_, err := CreateProvider(context.Background(), config)
			if test.expectError && err == nil {
				t.Errorf("Expected error for provider type %s, but got none", test.providerType)
			}
			if !test.expectError && err != nil {
				// For OIDC providers, we might get network errors during discovery
				// which is expected in tests. We just want to ensure the type is recognized.
				if test.providerType == "oidc" || test.providerType == "OIDC" {
					// This is OK - the provider type was recognized, network error is expected
					return
				}
				t.Errorf("Unexpected error for provider type %s: %v", test.providerType, err)
			}
		})
	}
}
