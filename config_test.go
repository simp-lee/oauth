package oauth

import (
	"testing"
)

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{
			name: "valid config",
			config: &Config{
				BaseURL:      "http://localhost:8080",
				CallbackPath: "/auth/callback",
				Providers: map[string]ProviderConfig{
					"test": {
						ClientID:     "test-id",
						ClientSecret: "test-secret",
					},
				},
			},
			wantErr: false,
		},
		{
			name:    "nil config",
			config:  nil,
			wantErr: true,
		},
		{
			name: "empty base URL",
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
			name: "invalid base URL",
			config: &Config{
				BaseURL:      "not-a-valid-url",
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
			name: "invalid callback path",
			config: &Config{
				BaseURL:      "http://localhost:8080",
				CallbackPath: "auth/callback", // Missing leading slash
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
		{
			name: "invalid provider config - missing client ID",
			config: &Config{
				BaseURL:      "http://localhost:8080",
				CallbackPath: "/auth/callback",
				Providers: map[string]ProviderConfig{
					"test": {
						ClientSecret: "test-secret",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid provider config - missing client secret",
			config: &Config{
				BaseURL:      "http://localhost:8080",
				CallbackPath: "/auth/callback",
				Providers: map[string]ProviderConfig{
					"test": {
						ClientID: "test-id",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "config with defaults applied",
			config: &Config{
				BaseURL: "http://localhost:8080",
				// CallbackPath empty - should get default
				// StateTimeout empty - should get default
				Providers: map[string]ProviderConfig{
					"test": {
						ClientID:     "test-id",
						ClientSecret: "test-secret",
					},
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateConfig(tt.config)

			if tt.wantErr {
				if err == nil {
					t.Errorf("ValidateConfig() error = nil, wantErr %v", tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("ValidateConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			// Check that defaults are applied
			if tt.config.CallbackPath == "" {
				t.Error("Default callback path not applied")
			}
			if tt.config.StateTimeout == 0 {
				t.Error("Default state timeout not applied")
			}

			// Verify defaults
			if tt.config.CallbackPath == "" && tt.config.CallbackPath != DefaultCallbackPath {
				t.Errorf("CallbackPath = %s, want %s", tt.config.CallbackPath, DefaultCallbackPath)
			}
			if tt.config.StateTimeout == 0 && tt.config.StateTimeout != DefaultStateTimeout {
				t.Errorf("StateTimeout = %v, want %v", tt.config.StateTimeout, DefaultStateTimeout)
			}
		})
	}
}

func TestValidateProviderConfig(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		config   ProviderConfig
		wantErr  bool
	}{
		{
			name:     "valid config",
			provider: "test",
			config: ProviderConfig{
				ClientID:     "test-id",
				ClientSecret: "test-secret",
				Scopes:       []string{"read", "write"},
			},
			wantErr: false,
		},
		{
			name:     "missing client ID",
			provider: "test",
			config: ProviderConfig{
				ClientSecret: "test-secret",
			},
			wantErr: true,
		},
		{
			name:     "missing client secret",
			provider: "test",
			config: ProviderConfig{
				ClientID: "test-id",
			},
			wantErr: true,
		},
		{
			name:     "invalid auth URL",
			provider: "test",
			config: ProviderConfig{
				ClientID:     "test-id",
				ClientSecret: "test-secret",
				AuthURL:      "not-a-valid-url",
			},
			wantErr: true,
		},
		{
			name:     "invalid token URL",
			provider: "test",
			config: ProviderConfig{
				ClientID:     "test-id",
				ClientSecret: "test-secret",
				TokenURL:     "not-a-valid-url",
			},
			wantErr: true,
		},
		{
			name:     "invalid user info URL",
			provider: "test",
			config: ProviderConfig{
				ClientID:     "test-id",
				ClientSecret: "test-secret",
				UserInfoURL:  "not-a-valid-url",
			},
			wantErr: true,
		},
		{
			name:     "valid with custom URLs",
			provider: "test",
			config: ProviderConfig{
				ClientID:     "test-id",
				ClientSecret: "test-secret",
				AuthURL:      "https://example.com/auth",
				TokenURL:     "https://example.com/token",
				UserInfoURL:  "https://example.com/userinfo",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateProviderConfig(tt.provider, tt.config)

			if tt.wantErr {
				if err == nil {
					t.Errorf("validateProviderConfig() error = nil, wantErr %v", tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("validateProviderConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestDefaultsApplied(t *testing.T) {
	config := &Config{
		BaseURL: "http://localhost:8080",
		Providers: map[string]ProviderConfig{
			"test": {
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	err := ValidateConfig(config)
	if err != nil {
		t.Fatalf("ValidateConfig() failed: %v", err)
	}

	// Check defaults
	if config.CallbackPath != DefaultCallbackPath {
		t.Errorf("CallbackPath = %s, want %s", config.CallbackPath, DefaultCallbackPath)
	}

	if config.StateTimeout != DefaultStateTimeout {
		t.Errorf("StateTimeout = %v, want %v", config.StateTimeout, DefaultStateTimeout)
	}
}
