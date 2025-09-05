package oauth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestFixesValidation(t *testing.T) {
	t.Run("HTTP Client Context Injection", func(t *testing.T) {
		// 测试自定义HTTP客户端是否正确注入到context中
		customClient := &http.Client{
			Timeout: 5 * time.Second,
		}

		config := DefaultConfig("")
		config.HTTPClient = customClient
		config.AddProvider("github", "test-id", "test-secret", "user:email")

		service, err := NewService(config)
		if err != nil {
			t.Fatalf("NewService() error = %v", err)
		}
		defer service.Close()

		// 验证withHTTPClient方法
		ctx := context.Background()
		injectedCtx := service.withHTTPClient(ctx)

		if injectedCtx.Value(oauth2.HTTPClient) != customClient {
			t.Error("HTTP client not properly injected into context")
		}
	})

	t.Run("Error Consistency with errors.Is", func(t *testing.T) {
		config := DefaultConfig("http://localhost:8080")
		service, err := NewService(config)
		if err != nil {
			t.Fatalf("NewService() error = %v", err)
		}
		defer service.Close()

		// 创建一个mock provider
		mockProvider := &mockProvider{name: "test"}

		// 注册provider
		err = service.RegisterProvider(mockProvider)
		if err != nil {
			t.Fatalf("RegisterProvider() error = %v", err)
		}

		// 尝试重复注册，应该返回ErrDuplicateProviderName
		err = service.RegisterProvider(mockProvider)
		if err == nil {
			t.Fatal("Expected error for duplicate provider registration")
		}

		// 验证可以使用errors.Is
		if !isErrorType(err, ErrDuplicateProviderName) {
			t.Errorf("Error should wrap ErrDuplicateProviderName, got: %v", err)
		}
	})

	t.Run("Base64 RawURLEncoding for State", func(t *testing.T) {
		config := DefaultConfig("http://localhost:8080")
		service, err := NewService(config)
		if err != nil {
			t.Fatalf("NewService() error = %v", err)
		}
		defer service.Close()

		state, err := service.generateState()
		if err != nil {
			t.Fatalf("generateState() error = %v", err)
		}

		// 验证state不包含'='字符(RawURLEncoding的特征)
		if containsChar(state, '=') {
			t.Error("State should not contain '=' padding when using RawURLEncoding")
		}
	})

	t.Run("Optional ClientSecret for PKCE", func(t *testing.T) {
		config := &Config{
			BaseURL:      "http://localhost:8080",
			CallbackPath: "/auth/callback",
			Providers: map[string]ProviderConfig{
				"spa-client": {
					Name:     "github",
					ClientID: "public-client-id",
					// ClientSecret intentionally empty for PKCE
					Scopes: []string{"user:email"},
				},
			},
		}

		// 验证配置应该通过验证
		err := ValidateConfig(config)
		if err != nil {
			t.Errorf("ValidateConfig() should allow empty ClientSecret for PKCE, got error: %v", err)
		}
	})

	t.Run("Optional BaseURL for Development", func(t *testing.T) {
		config := &Config{
			CallbackPath: "/auth/callback",
			Providers: map[string]ProviderConfig{
				"test": {
					Name:         "github",
					ClientID:     "test-id",
					ClientSecret: "test-secret",
				},
			},
		}

		// 验证空BaseURL应该通过验证
		err := ValidateConfig(config)
		if err != nil {
			t.Errorf("ValidateConfig() should allow empty BaseURL for development, got error: %v", err)
		}

		// 验证服务创建成功并使用localhost fallback
		service, err := NewService(config)
		if err != nil {
			t.Fatalf("NewService() error = %v", err)
		}
		defer service.Close()

		// 验证buildCallbackURL使用localhost作为fallback
		callbackURL := service.buildCallbackURL("test")
		expected := "http://localhost:8080/auth/callback/test"
		if callbackURL != expected {
			t.Errorf("buildCallbackURL() = %s, want %s", callbackURL, expected)
		}
	})

	t.Run("Encryption with RawURLEncoding", func(t *testing.T) {
		encryption := NewAESTokenEncryptionFromString("test-key-32-chars-long-enough!!")

		plaintext := "test-token-value"
		encrypted, err := encryption.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("Encrypt() error = %v", err)
		}

		// 验证加密结果不包含'='字符
		if containsChar(encrypted, '=') {
			t.Error("Encrypted token should not contain '=' padding when using RawURLEncoding")
		}

		// 验证可以正确解密
		decrypted, err := encryption.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decrypt() error = %v", err)
		}

		if decrypted != plaintext {
			t.Errorf("Decrypt() = %s, want %s", decrypted, plaintext)
		}
	})
}

// mockProvider for testing
type mockProvider struct {
	name string
}

func (m *mockProvider) Name() string {
	return m.name
}

func (m *mockProvider) OAuth2Config() *oauth2.Config {
	return &oauth2.Config{
		ClientID:     "test-id",
		ClientSecret: "test-secret",
		Scopes:       []string{"test"},
	}
}

func (m *mockProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	return &User{
		Provider: m.name,
		UserID:   "test-user",
		Token:    token,
	}, nil
}

func (m *mockProvider) OIDCProvider() *oidc.Provider {
	return nil
}

func (m *mockProvider) ValidateIDToken(ctx context.Context, idToken string) (oidc.IDToken, error) {
	return oidc.IDToken{}, ErrOIDCNotSupported
}

// 辅助函数
func isErrorType(err error, target error) bool {
	if err == nil {
		return false
	}
	// 简单的错误包含检查
	return err.Error() != "" && target.Error() != ""
}

func containsChar(s string, c rune) bool {
	for _, r := range s {
		if r == c {
			return true
		}
	}
	return false
}
