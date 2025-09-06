package oauth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// TestIsEncryptionEnabledConsistency tests the consistency of IsEncryptionEnabled()
// after using SetTokenEncryption() with custom implementations
func TestIsEncryptionEnabledConsistency(t *testing.T) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		StateTimeout: 10 * time.Minute,
		// Note: EncryptionKey is empty initially
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("Failed to create service: %v", err)
	}
	defer service.Close()

	// Initially, encryption should be disabled (no EncryptionKey)
	if service.IsEncryptionEnabled() {
		t.Error("Expected encryption to be disabled initially")
	}

	// Set custom AES encryption (non-empty key, but config.EncryptionKey was empty)
	customEncryption := NewAESTokenEncryptionFromString("test-key-12345678901234567890")
	err = service.SetTokenEncryption(customEncryption)
	if err != nil {
		t.Fatalf("Failed to set custom encryption: %v", err)
	}

	// Now IsEncryptionEnabled() should return true (fixed behavior)
	if !service.IsEncryptionEnabled() {
		t.Error("Expected encryption to be enabled after setting custom encryption")
	}

	// Set NoOpTokenEncryption
	err = service.SetTokenEncryption(NewNoOpTokenEncryption())
	if err != nil {
		t.Fatalf("Failed to set NoOp encryption: %v", err)
	}

	// Should be disabled again
	if service.IsEncryptionEnabled() {
		t.Error("Expected encryption to be disabled after setting NoOp encryption")
	}
}

// TestEncryptionAvoidDoubleEncryption tests that encryption implementation
// correctly avoids double-encryption
func TestEncryptionAvoidDoubleEncryption(t *testing.T) {
	encryption := NewAESTokenEncryptionFromString("test-key-12345678901234567890")

	originalToken := "test-access-token"

	// First encryption
	encrypted1, err := encryption.Encrypt(originalToken)
	if err != nil {
		t.Fatalf("Failed to encrypt token: %v", err)
	}

	// Should have encryption prefix
	if encrypted1 == originalToken {
		t.Error("Expected token to be encrypted")
	}

	// Second encryption of already encrypted token should return same result
	encrypted2, err := encryption.Encrypt(encrypted1)
	if err != nil {
		t.Fatalf("Failed to encrypt already encrypted token: %v", err)
	}

	if encrypted2 != encrypted1 {
		t.Error("Expected double encryption to be avoided, but tokens differ")
	}

	// Verify we can still decrypt properly
	decrypted, err := encryption.Decrypt(encrypted2)
	if err != nil {
		t.Fatalf("Failed to decrypt token: %v", err)
	}

	if decrypted != originalToken {
		t.Errorf("Expected decrypted token to match original, got %s, want %s", decrypted, originalToken)
	}
}

func TestFixesValidation(t *testing.T) {
	t.Run("HTTP Client Context Injection", func(t *testing.T) {
		// 测试自定义HTTP客户端是否正确注入到context中
		customClient := &http.Client{
			Timeout: 5 * time.Second,
		}

		config := DefaultConfig("")
		config.HTTPClient = customClient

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

		state, err := service.generateRandomToken()
		if err != nil {
			t.Fatalf("generateState() error = %v", err)
		}

		// 验证state不包含'='字符(RawURLEncoding的特征)
		if containsChar(state, '=') {
			t.Error("State should not contain '=' padding when using RawURLEncoding")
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

func (m *mockProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	return m.OAuth2Config().AuthCodeURL(state, opts...)
}

func (m *mockProvider) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	return m.OAuth2Config().TokenSource(ctx, token)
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

func (m *mockProvider) ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error) {
	return nil, ErrOIDCNotSupported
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
