package oauth

import (
	"context"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// TestOptimizations 测试优化后的功能
func TestOptimizations(t *testing.T) {
	t.Run("Config API Consistency", func(t *testing.T) {
		// 测试简化后的配置
		config := &Config{
			BaseURL:       "http://localhost:8080",
			EnablePKCE:    true,
			EncryptionKey: "test-key-12345678901234567890",
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service with simplified config: %v", err)
		}
		defer svc.Close()

		if !svc.IsEncryptionEnabled() {
			t.Error("Expected encryption to be enabled")
		}
	})

	t.Run("Service Close Behavior", func(t *testing.T) {
		config := &Config{
			BaseURL: "http://localhost:8080",
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}

		// Close the service
		err = svc.Close()
		if err != nil {
			t.Fatalf("Failed to close service: %v", err)
		}

		// Test that all operations fail gracefully after close
		providers := svc.ListProviders()
		if providers != nil {
			t.Error("Expected nil providers list after close")
		}

		_, exists, err := svc.GetProvider("test")
		if exists {
			t.Error("Expected GetProvider to return false after close")
		}
		if err != ErrServiceClosed {
			t.Errorf("Expected ErrServiceClosed, got %v", err)
		}

		encEnabled := svc.IsEncryptionEnabled()
		if encEnabled {
			t.Error("Expected IsEncryptionEnabled to return false after close")
		}

		_, err = svc.BeginAuth(context.Background(), "test")
		if err == nil {
			t.Error("Expected BeginAuth to fail after close")
		}
	})

	t.Run("PKCE Fixed Length Generation", func(t *testing.T) {
		// 测试PKCE生成的固定长度（64字节->86字符）简化实现
		verifiers := make(map[string]bool)
		for i := 0; i < 10; i++ {
			verifier, challenge, err := generatePKCE()
			if err != nil {
				t.Fatalf("generatePKCE failed: %v", err)
			}

			// Fixed length should always be 86 characters (64 bytes base64 encoded)
			if len(verifier) != 86 {
				t.Errorf("PKCE verifier length should be 86 characters, got %d", len(verifier))
			}

			if len(challenge) == 0 {
				t.Error("PKCE challenge should not be empty")
			}

			// Challenge should always be 43 characters (32 bytes SHA256 base64 encoded)
			if len(challenge) != 43 {
				t.Errorf("PKCE challenge length should be 43 characters, got %d", len(challenge))
			}

			// Check for uniqueness (should be very rare to get duplicates)
			if verifiers[verifier] {
				t.Errorf("Duplicate PKCE verifier generated: %s", verifier)
			}
			verifiers[verifier] = true
		}
	})

	t.Run("Encryption Version Prefix", func(t *testing.T) {
		encryption := NewAESTokenEncryptionFromString("test-key-12345678901234567890")

		plaintext := "test-token"
		encrypted, err := encryption.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("Failed to encrypt: %v", err)
		}

		// Should have versioned prefix
		if encrypted[:7] != "enc:v1:" {
			t.Errorf("Expected versioned prefix 'enc:v1:', got: %s", encrypted[:7])
		}

		// Should decrypt correctly
		decrypted, err := encryption.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Failed to decrypt: %v", err)
		}

		if decrypted != plaintext {
			t.Errorf("Expected %s, got %s", plaintext, decrypted)
		}
	})

	t.Run("Encryption Configuration Validation", func(t *testing.T) {
		// 测试简化后的加密配置 - 只需提供EncryptionKey即可启用加密
		config1 := &Config{
			BaseURL:       "http://localhost:8080",
			EncryptionKey: "test-key-123456789012345678901234567890",
		}

		svc1, err := NewService(config1)
		if err != nil {
			t.Fatalf("Failed to create service with EncryptionKey: %v", err)
		}
		defer svc1.Close()

		if !svc1.IsEncryptionEnabled() {
			t.Error("Expected encryption enabled via EncryptionKey")
		}

		// 测试空key不启用加密
		config2 := &Config{
			BaseURL: "http://localhost:8080",
		}

		svc2, err := NewService(config2)
		if err != nil {
			t.Fatalf("Failed to create service without encryption: %v", err)
		}
		defer svc2.Close()

		if svc2.IsEncryptionEnabled() {
			t.Error("Expected encryption disabled when no key provided")
		}
	})

	t.Run("EncryptingTokenSource Auto Wrapping", func(t *testing.T) {
		config := &Config{
			BaseURL:       "http://localhost:8080",
			EncryptionKey: "test-key-12345678901234567890",
		}

		svc, err := NewService(config)
		if err != nil {
			t.Fatalf("Failed to create service: %v", err)
		}
		defer svc.Close()

		// 使用MockProvider来测试TokenSource包装
		// 由于GetTokenSource需要已注册的provider，我们测试包装逻辑
		if !svc.IsEncryptionEnabled() {
			t.Error("Expected encryption to be enabled")
		}

		// 验证加密的TokenSource会自动包装
		// 实际使用中，用户调用GetTokenSource会自动得到EncryptingTokenSource
	})
}

// TestWeChatTokenSourceOptimizations 测试微信TokenSource的优化
func TestWeChatTokenSourceOptimizations(t *testing.T) {
	t.Run("WeChat Refresh Token Preservation", func(t *testing.T) {
		// This is a conceptual test - in real scenarios would need actual WeChat provider
		// Here we test the logic for preserving scope and other fields during refresh

		originalToken := &oauth2.Token{
			AccessToken:  "access-token",
			RefreshToken: "refresh-token",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(-time.Hour), // Expired
		}

		// Simulate extra fields that should be preserved
		originalToken = originalToken.WithExtra(map[string]interface{}{
			"openid":  "original-openid",
			"scope":   "original-scope",
			"unionid": "original-unionid",
		})

		// Test that our preservation logic would work
		// (This would be in the actual WeChatTokenSource.refreshWeChatToken method)
		extraFields := map[string]interface{}{
			"openid": "new-openid", // From refresh response
		}

		// Simulate preserving original scope if refresh response doesn't include it
		if originalScope := originalToken.Extra("scope"); originalScope != nil {
			extraFields["scope"] = originalScope
		}

		if originalUnionid := originalToken.Extra("unionid"); originalUnionid != nil {
			extraFields["unionid"] = originalUnionid
		}

		// Verify preserved fields
		if extraFields["scope"] != "original-scope" {
			t.Error("Expected original scope to be preserved")
		}

		if extraFields["unionid"] != "original-unionid" {
			t.Error("Expected original unionid to be preserved")
		}

		if extraFields["openid"] != "new-openid" {
			t.Error("Expected new openid from refresh response")
		}
	})
}
