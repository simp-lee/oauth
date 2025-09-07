package providers

import (
	"context"
	"strings"
	"testing"

	oauth "github.com/simp-lee/oauth"
)

func TestWeChatProviderAuthCodeURLFragment(t *testing.T) {
	ctx := context.Background()

	t.Run("H5 Provider AuthCodeURL includes #wechat_redirect", func(t *testing.T) {
		provider, err := newWeChatH5Provider(ctx, oauth.ProviderConfig{
			Name:         "test-h5",
			ClientID:     "test-appid",
			ClientSecret: "test-secret",
			RedirectURL:  "https://example.com/callback",
		})
		if err != nil {
			t.Fatalf("newWeChatH5Provider() error = %v", err)
		}

		// Test direct method call
		authURL := provider.AuthCodeURL("test-state")
		if !strings.Contains(authURL, "#wechat_redirect") {
			t.Errorf("H5 Provider AuthCodeURL should contain #wechat_redirect, got: %s", authURL)
		}

		// Verify it appears at the end
		if !strings.HasSuffix(authURL, "#wechat_redirect") {
			t.Errorf("H5 Provider AuthCodeURL should end with #wechat_redirect, got: %s", authURL)
		}
	})

	t.Run("Web Provider AuthCodeURL includes #wechat_redirect", func(t *testing.T) {
		provider, err := newWeChatWebProvider(ctx, oauth.ProviderConfig{
			Name:         "test-web",
			ClientID:     "test-appid",
			ClientSecret: "test-secret",
			RedirectURL:  "https://example.com/callback",
		})
		if err != nil {
			t.Fatalf("newWeChatWebProvider() error = %v", err)
		}

		// Test direct method call
		authURL := provider.AuthCodeURL("test-state")
		if !strings.Contains(authURL, "#wechat_redirect") {
			t.Errorf("Web Provider AuthCodeURL should contain #wechat_redirect, got: %s", authURL)
		}

		// Verify it appears at the end
		if !strings.HasSuffix(authURL, "#wechat_redirect") {
			t.Errorf("Web Provider AuthCodeURL should end with #wechat_redirect, got: %s", authURL)
		}
	})

	t.Run("Fragment is not duplicated", func(t *testing.T) {
		provider, err := newWeChatH5Provider(ctx, oauth.ProviderConfig{
			Name:         "test-dup",
			ClientID:     "test-appid",
			ClientSecret: "test-secret",
			RedirectURL:  "https://example.com/callback",
		})
		if err != nil {
			t.Fatalf("newWeChatH5Provider() error = %v", err)
		}

		// Call AuthCodeURL multiple times to ensure fragment is not duplicated
		authURL1 := provider.AuthCodeURL("test-state")
		authURL2 := provider.AuthCodeURL("test-state")

		// Count occurrences of #wechat_redirect
		count1 := strings.Count(authURL1, "#wechat_redirect")
		count2 := strings.Count(authURL2, "#wechat_redirect")

		if count1 != 1 {
			t.Errorf("Expected exactly 1 occurrence of #wechat_redirect in first call, got %d in: %s", count1, authURL1)
		}
		if count2 != 1 {
			t.Errorf("Expected exactly 1 occurrence of #wechat_redirect in second call, got %d in: %s", count2, authURL2)
		}
	})
}
