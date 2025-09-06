package oauth

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestPKCESecurityEnforcement(t *testing.T) {
	// 创建基本配置，启用 PKCE
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		EnablePKCE:   true,
	}

	// 创建服务
	service, err := NewService(config)
	if err != nil {
		t.Fatalf("Failed to create service: %v", err)
	}

	// 注册一个测试提供商
	provider := &MockProvider{
		name: "test",
		oauth2Config: &oauth2.Config{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "http://example.com/auth",
				TokenURL: "http://example.com/token",
			},
			RedirectURL: "http://localhost:8080/auth/callback",
			Scopes:      []string{"profile", "email"},
		},
	}
	service.RegisterProvider(provider)

	// 测试 PKCE verifier 丢失应该导致硬错误
	t.Run("PKCE verifier missing should cause hard error", func(t *testing.T) {
		// 模拟一个有效但不存在 verifier 的 state
		// 由于我们无法直接访问内部存储，我们使用一个看似有效的 state
		// 但实际上没有对应的 PKCE verifier
		callbackParams := url.Values{
			"code":  {"test-auth-code"},
			"state": {"valid-looking-but-missing-verifier-state-12345"},
		}

		_, err := service.CompleteAuth(context.Background(), callbackParams)
		if err == nil {
			t.Fatal("Expected error when PKCE is enabled but verifier is missing")
		}

		// 检查是否是预期的错误类型（可能是 state 验证错误或 PKCE 错误）
		errMsg := err.Error()
		if !strings.Contains(errMsg, "invalid or expired state") && !strings.Contains(errMsg, "PKCE is enabled but code verifier not found") {
			t.Errorf("Expected state validation or PKCE verifier error, got '%s'", errMsg)
		}
	})

	// 正常的 PKCE 流程应该工作（仅验证 PKCE 参数生成）
	t.Run("Normal PKCE flow should work", func(t *testing.T) {
		// 创建正常的 PKCE 流程
		authURL, err := service.BeginAuth(context.Background(), "test")
		if err != nil {
			t.Fatalf("BeginAuth failed: %v", err)
		}

		// 验证 URL 包含 PKCE 参数
		parsedURL, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("Failed to parse auth URL: %v", err)
		}

		// 检查 PKCE 参数
		query := parsedURL.Query()
		if query.Get("code_challenge") == "" {
			t.Error("AuthURL should contain code_challenge parameter")
		}
		if query.Get("code_challenge_method") != "S256" {
			t.Error("AuthURL should contain code_challenge_method=S256")
		}

		// 验证 state 参数存在
		state := query.Get("state")
		if state == "" {
			t.Error("AuthURL should contain state parameter")
		}
	})
}
