package providers

import (
	"context"
	"testing"

	oauth "github.com/simp-lee/oauth"
)

func TestCreateProvider(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name        string
		config      oauth.ProviderConfig
		expectError bool
	}{
		{
			name: "GitHub provider",
			config: oauth.ProviderConfig{
				Type:         "github",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
			expectError: false,
		},
		{
			name: "Google provider",
			config: oauth.ProviderConfig{
				Type:         "google",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
			expectError: false,
		},
		{
			name: "WeChat H5 provider",
			config: oauth.ProviderConfig{
				Type:         "wechat-h5",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
			expectError: false,
		},
		{
			name: "WeChat Web provider",
			config: oauth.ProviderConfig{
				Type:         "wechat-web",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
			expectError: false,
		},
		{
			name: "Unsupported provider",
			config: oauth.ProviderConfig{
				Type:         "unsupported",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, err := CreateProvider(ctx, tt.config)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error for %s, but got none", tt.name)
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error for %s: %v", tt.name, err)
				return
			}

			if provider == nil {
				t.Errorf("Expected provider for %s, but got nil", tt.name)
				return
			}

			// Verify provider has expected name
			expectedName := tt.config.Name
			if expectedName == "" {
				expectedName = tt.config.Type // Default name fallback
			}

			if provider.Name() != expectedName {
				t.Errorf("Expected provider name %s, got %s", expectedName, provider.Name())
			}
		})
	}
}

func TestCreateProviderWithCustomName(t *testing.T) {
	ctx := context.Background()

	provider, err := CreateProvider(ctx, oauth.ProviderConfig{
		Name:         "my-custom-github",
		Type:         "github",
		ClientID:     "test-id",
		ClientSecret: "test-secret",
	})

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if provider.Name() != "my-custom-github" {
		t.Errorf("Expected provider name 'my-custom-github', got %s", provider.Name())
	}
}
