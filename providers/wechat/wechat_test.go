package wechat

import (
	"context"
	"testing"

	"github.com/simp-lee/oauth"
	"golang.org/x/oauth2"
)

func TestNew(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
		Scopes:       []string{"snsapi_login"},
		Extra: map[string]string{
			"language": "zh_CN",
		},
	}

	provider, err := New(config)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if provider.Name() != "wechat" {
		t.Errorf("Name() = %s, want wechat", provider.Name())
	}

	oauth2Config := provider.OAuth2Config()
	if oauth2Config.ClientID != config.ClientID {
		t.Errorf("ClientID = %s, want %s", oauth2Config.ClientID, config.ClientID)
	}

	if oauth2Config.ClientSecret != config.ClientSecret {
		t.Errorf("ClientSecret = %s, want %s", oauth2Config.ClientSecret, config.ClientSecret)
	}

	if provider.language != "zh_CN" {
		t.Errorf("Language = %s, want zh_CN", provider.language)
	}

	if len(oauth2Config.Scopes) != 1 || oauth2Config.Scopes[0] != "snsapi_login" {
		t.Errorf("Scopes = %v, want [snsapi_login]", oauth2Config.Scopes)
	}
}

func TestNewWithDefaults(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
	}

	provider, err := New(config)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	oauth2Config := provider.OAuth2Config()
	if len(oauth2Config.Scopes) != 1 || oauth2Config.Scopes[0] != "snsapi_login" {
		t.Errorf("Scopes = %v, want [snsapi_login]", oauth2Config.Scopes)
	}

	if provider.language != "zh_CN" {
		t.Errorf("Language = %s, want zh_CN", provider.language)
	}

	if oauth2Config.Endpoint.AuthURL != defaultAuthURL {
		t.Errorf("AuthURL = %s, want %s", oauth2Config.Endpoint.AuthURL, defaultAuthURL)
	}

	if oauth2Config.Endpoint.TokenURL != defaultTokenURL {
		t.Errorf("TokenURL = %s, want %s", oauth2Config.Endpoint.TokenURL, defaultTokenURL)
	}
}

func TestCallbackURL(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
		RedirectURL:  "http://localhost:8080/auth/callback/wechat",
	}

	provider, err := New(config)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	oauth2Config := provider.OAuth2Config()
	if oauth2Config.RedirectURL != config.RedirectURL {
		t.Errorf("RedirectURL = %s, want %s", oauth2Config.RedirectURL, config.RedirectURL)
	}
}

func TestProvider_OIDCSupport(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
	}

	provider, err := New(config)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if provider.OIDCProvider() != nil {
		t.Error("OIDCProvider() = non-nil, want nil")
	}
}

func TestProvider_ValidateIDToken(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
	}

	provider, err := New(config)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	_, err = provider.ValidateIDToken(context.Background(), "dummy-token")
	if err != oauth.ErrOIDCNotSupported {
		t.Errorf("ValidateIDToken() error = %v, want %v", err, oauth.ErrOIDCNotSupported)
	}
}

func TestExtractOpenIDFromToken(t *testing.T) {
	tests := []struct {
		name     string
		extra    map[string]interface{}
		expected string
	}{
		{
			name: "valid openid",
			extra: map[string]interface{}{
				"openid": "test-openid-123",
			},
			expected: "test-openid-123",
		},
		{
			name:     "no openid",
			extra:    map[string]interface{}{},
			expected: "",
		},
		{
			name:     "nil extra",
			extra:    nil,
			expected: "",
		},
		{
			name: "openid not string",
			extra: map[string]interface{}{
				"openid": 123,
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := &oauth2.Token{}
			if tt.extra != nil {
				token = token.WithExtra(tt.extra)
			}

			result := extractOpenIDFromToken(token)
			if result != tt.expected {
				t.Errorf("extractOpenIDFromToken() = %s, want %s", result, tt.expected)
			}
		})
	}
}

func TestSanitizeLanguage(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"zh_CN", "zh_CN"},
		{"zh_TW", "zh_TW"},
		{"en", "en"},
		{"invalid", "zh_CN"}, // default
		{"", "zh_CN"},        // default
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := sanitizeLanguage(tt.input)
			if result != tt.expected {
				t.Errorf("sanitizeLanguage(%s) = %s, want %s", tt.input, result, tt.expected)
			}
		})
	}
}

func TestContainsScope(t *testing.T) {
	scopes := []string{"snsapi_login", "snsapi_userinfo"}

	if !containsScope(scopes, "snsapi_login") {
		t.Error("containsScope should find snsapi_login")
	}

	if !containsScope(scopes, "snsapi_userinfo") {
		t.Error("containsScope should find snsapi_userinfo")
	}

	if containsScope(scopes, "not_found") {
		t.Error("containsScope should not find not_found")
	}

	if containsScope(nil, "any") {
		t.Error("containsScope should not find anything in nil slice")
	}
}

func TestCoalesce(t *testing.T) {
	tests := []struct {
		name     string
		provided string
		fallback string
		expected string
	}{
		{"provided not empty", "custom", "default", "custom"},
		{"provided empty", "", "default", "default"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := coalesce(tt.provided, tt.fallback)
			if result != tt.expected {
				t.Errorf("coalesce(%s, %s) = %s, want %s", tt.provided, tt.fallback, result, tt.expected)
			}
		})
	}
}

func TestBuildLocation(t *testing.T) {
	tests := []struct {
		name     string
		country  string
		province string
		city     string
		expected string
	}{
		{"all provided", "China", "Beijing", "Chaoyang", "China, Beijing, Chaoyang"},
		{"country and province", "China", "Beijing", "", "China, Beijing"},
		{"country only", "China", "", "", "China"},
		{"empty", "", "", "", ""},
		{"province and city without country", "", "Beijing", "Chaoyang", "Beijing, Chaoyang"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildLocation(tt.country, tt.province, tt.city)
			if result != tt.expected {
				t.Errorf("buildLocation(%s, %s, %s) = %s, want %s",
					tt.country, tt.province, tt.city, result, tt.expected)
			}
		})
	}
}
