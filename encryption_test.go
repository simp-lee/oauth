package oauth

import (
	"testing"
	"time"
)

func TestAESTokenEncryption(t *testing.T) {
	key := "test-key-for-encryption-32chars"
	encryption := NewAESTokenEncryptionFromString(key)

	t.Run("Encrypt and decrypt token", func(t *testing.T) {
		original := "test-access-token-123456789"

		// Test encryption
		encrypted, err := encryption.Encrypt(original)
		if err != nil {
			t.Fatalf("Encryption failed: %v", err)
		}

		// Verify it's actually encrypted
		if encrypted == original {
			t.Error("Token was not encrypted")
		}

		// Test decryption
		decrypted, err := encryption.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decryption failed: %v", err)
		}

		// Verify decryption result
		if decrypted != original {
			t.Errorf("Expected %s, got %s", original, decrypted)
		}
	})

	t.Run("Empty string handling", func(t *testing.T) {
		encrypted, err := encryption.Encrypt("")
		if err != nil {
			t.Fatalf("Empty string encryption failed: %v", err)
		}

		if encrypted != "" {
			t.Error("Empty string should remain empty")
		}

		decrypted, err := encryption.Decrypt("")
		if err != nil {
			t.Fatalf("Empty string decryption failed: %v", err)
		}

		if decrypted != "" {
			t.Error("Empty string should remain empty")
		}
	})
}

func TestNoOpTokenEncryption(t *testing.T) {
	encryption := NewNoOpTokenEncryption()

	original := "test-token"

	encrypted, err := encryption.Encrypt(original)
	if err != nil {
		t.Fatalf("NoOp encryption failed: %v", err)
	}

	if encrypted != original {
		t.Errorf("NoOp encryption should return original: expected %s, got %s", original, encrypted)
	}

	decrypted, err := encryption.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("NoOp decryption failed: %v", err)
	}

	if decrypted != original {
		t.Errorf("NoOp decryption should return original: expected %s, got %s", original, decrypted)
	}
}

func TestTokenEncryptDecryptSensitiveFields(t *testing.T) {
	encryption := NewAESTokenEncryptionFromString("test-key-for-token-encryption32")

	// Create a test token
	expiresAt := time.Now().Add(time.Hour)
	token := &Token{
		AccessToken:  "test-access-token",
		RefreshToken: "test-refresh-token",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
		ExpiresAt:    &expiresAt,
		Scope:        "read write",
	}

	// Store original values
	originalAccess := token.AccessToken
	originalRefresh := token.RefreshToken

	// Test encryption
	err := token.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Token encryption failed: %v", err)
	}

	// Verify tokens are encrypted
	if token.AccessToken == originalAccess {
		t.Error("Access token was not encrypted")
	}
	if token.RefreshToken == originalRefresh {
		t.Error("Refresh token was not encrypted")
	}

	// Verify non-sensitive fields are unchanged
	if token.TokenType != "Bearer" {
		t.Error("Token type should not be encrypted")
	}
	if token.ExpiresIn != 3600 {
		t.Error("ExpiresIn should not be encrypted")
	}

	// Test decryption
	err = token.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Token decryption failed: %v", err)
	}

	// Verify tokens are decrypted back to original
	if token.AccessToken != originalAccess {
		t.Errorf("Access token decryption failed: expected %s, got %s", originalAccess, token.AccessToken)
	}
	if token.RefreshToken != originalRefresh {
		t.Errorf("Refresh token decryption failed: expected %s, got %s", originalRefresh, token.RefreshToken)
	}
}

func TestUserEncryptDecryptSensitiveFields(t *testing.T) {
	encryption := NewAESTokenEncryptionFromString("test-key-for-user-encryption-32")

	// Create a test user
	expiresAt := time.Now().Add(time.Hour)
	user := &User{
		Provider:     "wechat",
		UserID:       "test-user-123",
		Email:        "test@example.com",
		Name:         "Test User",
		AccessToken:  "test-access-token",
		RefreshToken: "test-refresh-token",
		ExpiresAt:    &expiresAt,
	}

	// Store original values
	originalAccess := user.AccessToken
	originalRefresh := user.RefreshToken

	// Test encryption
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("User encryption failed: %v", err)
	}

	// Verify tokens are encrypted
	if user.AccessToken == originalAccess {
		t.Error("Access token was not encrypted")
	}
	if user.RefreshToken == originalRefresh {
		t.Error("Refresh token was not encrypted")
	}

	// Verify non-sensitive fields are unchanged
	if user.Provider != "wechat" {
		t.Error("Provider should not be encrypted")
	}
	if user.Name != "Test User" {
		t.Error("Name should not be encrypted")
	}

	// Test decryption
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("User decryption failed: %v", err)
	}

	// Verify tokens are decrypted back to original
	if user.AccessToken != originalAccess {
		t.Errorf("Access token decryption failed: expected %s, got %s", originalAccess, user.AccessToken)
	}
	if user.RefreshToken != originalRefresh {
		t.Errorf("Refresh token decryption failed: expected %s, got %s", originalRefresh, user.RefreshToken)
	}
}
