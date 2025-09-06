package oauth

import (
	"testing"
)

// TestNewFeatures 测试新增的功能
func TestNewFeatures(t *testing.T) {
	t.Run("PKCE Support", func(t *testing.T) {
		config := &Config{
			BaseURL:     "http://localhost:8080",
			PKCEEnabled: true,
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		// 测试PKCE生成
		verifier, challenge, err := svc.generatePKCE()
		if err != nil {
			t.Fatalf("generatePKCE failed: %v", err)
		}

		if len(verifier) < 43 || len(verifier) > 128 {
			t.Errorf("PKCE verifier length %d is outside valid range [43-128]", len(verifier))
		}

		if len(challenge) == 0 {
			t.Error("PKCE challenge should not be empty")
		}
	})

	t.Run("Encryption Configuration", func(t *testing.T) {
		config := &Config{
			BaseURL:       "http://localhost:8080",
			EncryptionKey: "test-encryption-key-32-chars-long",
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		// 验证加密功能启用
		if !svc.IsEncryptionEnabled() {
			t.Error("Encryption should be enabled when EncryptionKey is provided")
		}

		// 测试加密服务
		encryption := svc.GetTokenEncryption()
		if encryption == nil {
			t.Error("TokenEncryption should not be nil when encryption is enabled")
		}

		// 测试加密/解密
		testToken := "test-access-token"
		encrypted, err := encryption.Encrypt(testToken)
		if err != nil {
			t.Fatalf("Encryption failed: %v", err)
		}

		decrypted, err := encryption.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decryption failed: %v", err)
		}

		if decrypted != testToken {
			t.Errorf("Decrypted token %s does not match original %s", decrypted, testToken)
		}
	})

	t.Run("No Encryption by Default", func(t *testing.T) {
		config := DefaultConfig("http://localhost:8080")

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		if svc.IsEncryptionEnabled() {
			t.Error("Encryption should be disabled by default")
		}
	})
}
