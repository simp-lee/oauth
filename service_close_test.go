package oauth

import (
	"testing"

	"golang.org/x/oauth2"
)

func TestGetProviderDistinctErrorStates(t *testing.T) {
	// 创建服务
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
	}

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

	t.Run("GetProvider with existing provider", func(t *testing.T) {
		provider, exists, err := service.GetProvider("test")
		if err != nil {
			t.Errorf("Expected no error, got %v", err)
		}
		if !exists {
			t.Error("Expected provider to exist")
		}
		if provider == nil {
			t.Error("Expected provider to be non-nil")
		}
	})

	t.Run("GetProvider with non-existing provider", func(t *testing.T) {
		provider, exists, err := service.GetProvider("nonexistent")
		if err != nil {
			t.Errorf("Expected no error, got %v", err)
		}
		if exists {
			t.Error("Expected provider to not exist")
		}
		if provider != nil {
			t.Error("Expected provider to be nil")
		}
	})

	t.Run("GetProvider after service closed", func(t *testing.T) {
		// 关闭服务
		service.Close()

		provider, exists, err := service.GetProvider("test")
		if err == nil {
			t.Error("Expected error after service is closed")
		}
		if err != ErrServiceClosed {
			t.Errorf("Expected ErrServiceClosed, got %v", err)
		}
		if exists {
			t.Error("Expected exists to be false after service is closed")
		}
		if provider != nil {
			t.Error("Expected provider to be nil after service is closed")
		}
	})

	t.Run("GetProvider with nonexistent provider after service closed", func(t *testing.T) {
		// 服务已经关闭，即使查询不存在的提供商也应该返回 ErrServiceClosed
		provider, exists, err := service.GetProvider("nonexistent")
		if err == nil {
			t.Error("Expected error after service is closed")
		}
		if err != ErrServiceClosed {
			t.Errorf("Expected ErrServiceClosed, got %v", err)
		}
		if exists {
			t.Error("Expected exists to be false after service is closed")
		}
		if provider != nil {
			t.Error("Expected provider to be nil after service is closed")
		}
	})
}
