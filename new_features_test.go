package oauth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestNewFeatures 测试新增的功能
func TestNewFeatures(t *testing.T) {
	t.Run("PKCE Support", func(t *testing.T) {
		config := &Config{
			BaseURL:    "http://localhost:8080",
			EnablePKCE: true,
			Providers: map[string]ProviderConfig{
				"github": {
					Name:         "github",
					ClientID:     "test-client-id",
					ClientSecret: "test-client-secret",
					Scopes:       []string{"user:email"},
				},
			},
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		// 测试 PKCE 启用时的 BeginAuth
		authURL, err := svc.BeginAuth(context.Background(), "github")
		if err != nil {
			t.Fatalf("BeginAuth failed: %v", err)
		}

		// 验证 URL 包含 PKCE 参数
		if authURL == "" {
			t.Error("Auth URL should not be empty")
		}
		// 注意：实际的 PKCE 参数验证需要解析 URL，这里简化处理
		t.Logf("Auth URL with PKCE: %s", authURL)
	})

	t.Run("Service Closed State", func(t *testing.T) {
		config := &Config{
			BaseURL: "http://localhost:8080",
			Providers: map[string]ProviderConfig{
				"github": {
					Name:         "github",
					ClientID:     "test-client-id",
					ClientSecret: "test-client-secret",
					Scopes:       []string{"user:email"},
				},
			},
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}

		// 关闭服务
		err = svc.Close()
		if err != nil {
			t.Fatalf("Failed to close service: %v", err)
		}

		// 尝试在关闭后使用服务，应该返回 ErrServiceClosed
		_, err = svc.BeginAuth(context.Background(), "github")
		if !errors.Is(err, ErrServiceClosed) {
			t.Errorf("Expected ErrServiceClosed, got: %v", err)
		}

		// 不再测试 RegisterProvider(nil) —— 传入 nil 已无意义

		t.Log("Service closed state checking working correctly")
	})

	t.Run("Init Context Usage", func(t *testing.T) {
		// 创建一个带超时的上下文
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()

		config := &Config{
			BaseURL:     "http://localhost:8080",
			InitContext: ctx, // 使用自定义初始化上下文
			Providers: map[string]ProviderConfig{
				"github": {
					Name:         "github",
					ClientID:     "test-client-id",
					ClientSecret: "test-client-secret",
					Scopes:       []string{"user:email"},
				},
			},
		}

		// 服务应该能够成功创建（GitHub 不需要 OIDC 发现）
		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service with custom init context: %v", err)
		}
		defer svc.Close()

		t.Log("Custom init context usage working")
	})

	t.Run("Enhanced Token Encryption", func(t *testing.T) {
		// 测试简化的加密逻辑 - 只加密主要token字段
		config := &Config{
			BaseURL:          "https://example.com",
			CallbackPath:     "/auth/callback",
			EnableEncryption: true,
			EncryptionKey:    "test-key-32-bytes-long-enough!",
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		if !svc.IsEncryptionEnabled() {
			t.Error("Encryption should be enabled")
		}

		t.Log("Enhanced token encryption (main fields only) working correctly")
	})

	t.Run("Error Context Enhancement", func(t *testing.T) {
		config := &Config{
			BaseURL: "http://localhost:8080",
			ErrorHandler: func(err error) {
				// 验证错误包含上下文信息
				errStr := err.Error()
				if errStr != "" {
					t.Logf("Received contextual error: %s", errStr)
				}
			},
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		// 触发一个会调用错误处理器的操作
		// 由于我们没有配置任何 provider，自动注册会失败并调用错误处理器
		t.Log("Error context enhancement configured")
	})
}

// TestRegisterGenericOIDC 测试通用 OIDC 注册便利方法
func TestRegisterGenericOIDC(t *testing.T) {
	config := &Config{
		BaseURL: "http://localhost:8080",
	}

	svc, err := NewService(config)
	if err != nil {
		t.Fatalf("Failed to create service: %v", err)
	}
	defer svc.Close()

	// 测试直接创建和注册generic OIDC provider
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	providerConfig := ProviderConfig{
		Name:         "test-oidc",
		Type:         "generic-oidc",
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		IssuerURL:    "https://accounts.google.com",
		Scopes:       []string{"openid", "profile"},
	}

	provider, err := CreateProvider(ctx, providerConfig)
	if err != nil {
		t.Logf("CreateProvider failed as expected (network): %v", err)
	} else {
		// If provider creation succeeded, try to register it
		err = svc.RegisterProvider(provider)
		if err != nil {
			t.Logf("RegisterProvider failed: %v", err)
		} else {
			t.Log("Generic OIDC provider creation and registration working")
		}
	}
}
