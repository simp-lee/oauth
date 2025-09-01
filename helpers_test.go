package oauth

import (
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	baseURL := "https://example.com"
	config := DefaultConfig(baseURL)

	if config.BaseURL != baseURL {
		t.Errorf("BaseURL = %s, want %s", config.BaseURL, baseURL)
	}

	if config.CallbackPath != DefaultCallbackPath {
		t.Errorf("CallbackPath = %s, want %s", config.CallbackPath, DefaultCallbackPath)
	}

	if config.StateTimeout != DefaultStateTimeout {
		t.Errorf("StateTimeout = %v, want %v", config.StateTimeout, DefaultStateTimeout)
	}

	if config.HTTPTimeout != DefaultHTTPTimeout {
		t.Errorf("HTTPTimeout = %v, want %v", config.HTTPTimeout, DefaultHTTPTimeout)
	}

	if config.Providers == nil {
		t.Error("Providers map should be initialized")
	}

	if config.EnableEncryption {
		t.Error("EnableEncryption should be false by default")
	}
}

func TestConfigAddProvider(t *testing.T) {
	config := &Config{}

	// Test adding provider to nil map
	config.AddProvider("github", "client-id", "client-secret", "user:email", "read:user")

	if config.Providers == nil {
		t.Fatal("Providers map should be initialized")
	}

	provider, exists := config.Providers["github"]
	if !exists {
		t.Fatal("Provider 'github' should exist")
	}

	if provider.ClientID != "client-id" {
		t.Errorf("ClientID = %s, want %s", provider.ClientID, "client-id")
	}

	if provider.ClientSecret != "client-secret" {
		t.Errorf("ClientSecret = %s, want %s", provider.ClientSecret, "client-secret")
	}

	expectedScopes := []string{"user:email", "read:user"}
	if len(provider.Scopes) != len(expectedScopes) {
		t.Fatalf("Scopes length = %d, want %d", len(provider.Scopes), len(expectedScopes))
	}

	for i, scope := range expectedScopes {
		if provider.Scopes[i] != scope {
			t.Errorf("Scopes[%d] = %s, want %s", i, provider.Scopes[i], scope)
		}
	}

	// Test adding another provider to existing map
	config.AddProvider("google", "google-id", "google-secret")

	if len(config.Providers) != 2 {
		t.Errorf("Providers length = %d, want 2", len(config.Providers))
	}

	googleProvider := config.Providers["google"]
	if googleProvider.ClientID != "google-id" {
		t.Errorf("Google ClientID = %s, want %s", googleProvider.ClientID, "google-id")
	}
}

func TestConfigEnableTokenEncryption(t *testing.T) {
	config := &Config{}
	encryptionKey := "test-encryption-key-32-bytes-long"

	config.EnableTokenEncryption(encryptionKey)

	if !config.EnableEncryption {
		t.Error("EnableEncryption should be true")
	}

	if config.EncryptionKey != encryptionKey {
		t.Errorf("EncryptionKey = %s, want %s", config.EncryptionKey, encryptionKey)
	}
}

func TestConfigSetHTTPTimeout(t *testing.T) {
	config := &Config{}
	timeout := 60 * time.Second

	config.SetHTTPTimeout(timeout)

	if config.HTTPTimeout != timeout {
		t.Errorf("HTTPTimeout = %v, want %v", config.HTTPTimeout, timeout)
	}
}

func TestParseCallbackParams(t *testing.T) {
	tests := []struct {
		name        string
		callbackURL string
		wantErr     bool
		wantParams  map[string]string
	}{
		{
			name:        "valid callback URL with params",
			callbackURL: "https://example.com/auth/callback?code=auth-code&state=oauth-state",
			wantErr:     false,
			wantParams: map[string]string{
				"code":  "auth-code",
				"state": "oauth-state",
			},
		},
		{
			name:        "URL without params",
			callbackURL: "https://example.com/auth/callback",
			wantErr:     false,
			wantParams:  map[string]string{},
		},
		{
			name:        "URL with error param",
			callbackURL: "https://example.com/auth/callback?error=access_denied&error_description=User+denied+access",
			wantErr:     false,
			wantParams: map[string]string{
				"error":             "access_denied",
				"error_description": "User denied access",
			},
		},
		{
			name:        "invalid URL",
			callbackURL: "://invalid-url",
			wantErr:     true,
			wantParams:  nil,
		},
		{
			name:        "URL with fragment",
			callbackURL: "https://example.com/auth/callback#token=access-token&token_type=Bearer",
			wantErr:     false,
			wantParams:  map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params, err := ParseCallbackParams(tt.callbackURL)

			if tt.wantErr {
				if err == nil {
					t.Error("ParseCallbackParams() error = nil, wantErr true")
				}
				return
			}

			if err != nil {
				t.Errorf("ParseCallbackParams() error = %v, wantErr false", err)
				return
			}

			if params == nil {
				t.Fatal("ParseCallbackParams() returned nil params")
			}

			for key, expectedValue := range tt.wantParams {
				actualValue := params.Get(key)
				if actualValue != expectedValue {
					t.Errorf("Param[%s] = %s, want %s", key, actualValue, expectedValue)
				}
			}

			// Check that no extra params exist
			if len(params) != len(tt.wantParams) {
				t.Errorf("Number of params = %d, want %d", len(params), len(tt.wantParams))
			}
		})
	}
}
