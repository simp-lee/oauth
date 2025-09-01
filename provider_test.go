package oauth

import (
	"testing"
	"time"
)

func TestTokenIsExpired(t *testing.T) {
	tests := []struct {
		name        string
		token       *Token
		wantExpired bool
	}{
		{
			name: "nil expires at",
			token: &Token{
				AccessToken: "token",
				ExpiresAt:   nil,
			},
			wantExpired: false,
		},
		{
			name: "token not expired",
			token: &Token{
				AccessToken: "token",
				ExpiresAt:   &[]time.Time{time.Now().Add(time.Hour)}[0],
			},
			wantExpired: false,
		},
		{
			name: "token expired",
			token: &Token{
				AccessToken: "token",
				ExpiresAt:   &[]time.Time{time.Now().Add(-time.Hour)}[0],
			},
			wantExpired: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.token.IsExpired(); got != tt.wantExpired {
				t.Errorf("Token.IsExpired() = %v, want %v", got, tt.wantExpired)
			}
		})
	}
}

func TestTokenValid(t *testing.T) {
	tests := []struct {
		name      string
		token     *Token
		wantValid bool
	}{
		{
			name: "valid token",
			token: &Token{
				AccessToken: "valid-token",
				ExpiresAt:   &[]time.Time{time.Now().Add(time.Hour)}[0],
			},
			wantValid: true,
		},
		{
			name: "valid token without expiration",
			token: &Token{
				AccessToken: "valid-token",
				ExpiresAt:   nil,
			},
			wantValid: true,
		},
		{
			name: "empty access token",
			token: &Token{
				AccessToken: "",
				ExpiresAt:   &[]time.Time{time.Now().Add(time.Hour)}[0],
			},
			wantValid: false,
		},
		{
			name: "expired token",
			token: &Token{
				AccessToken: "expired-token",
				ExpiresAt:   &[]time.Time{time.Now().Add(-time.Hour)}[0],
			},
			wantValid: false,
		},
		{
			name: "empty token and expired",
			token: &Token{
				AccessToken: "",
				ExpiresAt:   &[]time.Time{time.Now().Add(-time.Hour)}[0],
			},
			wantValid: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.token.Valid(); got != tt.wantValid {
				t.Errorf("Token.Valid() = %v, want %v", got, tt.wantValid)
			}
		})
	}
}

func TestTokenEncryptDecryptSensitiveFields_CompleteFlow(t *testing.T) {
	// Create token with sensitive data
	token := &Token{
		AccessToken:  "access-token-123",
		RefreshToken: "refresh-token-456",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
		Scope:        "read:user",
	}

	// Test with AES encryption
	encryption := NewAESTokenEncryptionFromString("test-key-32-bytes-long-for-aes256")

	// Encrypt sensitive fields
	err := token.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() error = %v", err)
	}

	// Verify tokens are encrypted (different from original)
	if token.AccessToken == "access-token-123" {
		t.Error("AccessToken should be encrypted")
	}
	if token.RefreshToken == "refresh-token-456" {
		t.Error("RefreshToken should be encrypted")
	}

	// Verify non-sensitive fields are unchanged
	if token.TokenType != "Bearer" {
		t.Error("TokenType should not be changed")
	}
	if token.ExpiresIn != 3600 {
		t.Error("ExpiresIn should not be changed")
	}
	if token.Scope != "read:user" {
		t.Error("Scope should not be changed")
	}

	// Decrypt sensitive fields
	err = token.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("DecryptSensitiveFields() error = %v", err)
	}

	// Verify tokens are decrypted back to original values
	if token.AccessToken != "access-token-123" {
		t.Errorf("AccessToken after decrypt = %s, want %s", token.AccessToken, "access-token-123")
	}
	if token.RefreshToken != "refresh-token-456" {
		t.Errorf("RefreshToken after decrypt = %s, want %s", token.RefreshToken, "refresh-token-456")
	}

	// Verify other fields are still unchanged
	if token.TokenType != "Bearer" {
		t.Error("TokenType should not be changed after decrypt")
	}
	if token.ExpiresIn != 3600 {
		t.Error("ExpiresIn should not be changed after decrypt")
	}
}

func TestTokenEncryptionWithNoEncryption(t *testing.T) {
	token := &Token{
		AccessToken:  "access-token-123",
		RefreshToken: "refresh-token-456",
	}

	// Test with nil encryption
	err := token.EncryptSensitiveFields(nil)
	if err != nil {
		t.Errorf("EncryptSensitiveFields(nil) should not error, got %v", err)
	}

	// Tokens should remain unchanged
	if token.AccessToken != "access-token-123" {
		t.Error("AccessToken should be unchanged with nil encryption")
	}
	if token.RefreshToken != "refresh-token-456" {
		t.Error("RefreshToken should be unchanged with nil encryption")
	}

	// Same for decryption
	err = token.DecryptSensitiveFields(nil)
	if err != nil {
		t.Errorf("DecryptSensitiveFields(nil) should not error, got %v", err)
	}

	if token.AccessToken != "access-token-123" {
		t.Error("AccessToken should be unchanged with nil decryption")
	}
	if token.RefreshToken != "refresh-token-456" {
		t.Error("RefreshToken should be unchanged with nil decryption")
	}
}

func TestTokenEncryptionWithEmptyTokens(t *testing.T) {
	token := &Token{
		AccessToken:  "",
		RefreshToken: "",
		TokenType:    "Bearer",
	}

	encryption := NewAESTokenEncryptionFromString("test-key-32-bytes-long-for-aes256")

	// Encrypt empty tokens
	err := token.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() with empty tokens error = %v", err)
	}

	// Empty tokens should remain empty
	if token.AccessToken != "" {
		t.Error("Empty AccessToken should remain empty after encryption")
	}
	if token.RefreshToken != "" {
		t.Error("Empty RefreshToken should remain empty after encryption")
	}

	// Decrypt empty tokens
	err = token.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("DecryptSensitiveFields() with empty tokens error = %v", err)
	}

	// Should still be empty
	if token.AccessToken != "" {
		t.Error("Empty AccessToken should remain empty after decryption")
	}
	if token.RefreshToken != "" {
		t.Error("Empty RefreshToken should remain empty after decryption")
	}

	// Non-sensitive fields should be unchanged
	if token.TokenType != "Bearer" {
		t.Error("TokenType should not be changed")
	}
}

func TestTokenEncryptionError(t *testing.T) {
	token := &Token{
		AccessToken:  "access-token-123",
		RefreshToken: "refresh-token-456",
	}

	// Create encryption with invalid key to trigger errors
	encryption := &mockFailingEncryption{}

	// Test encryption error
	err := token.EncryptSensitiveFields(encryption)
	if err == nil {
		t.Error("EncryptSensitiveFields() should return error with failing encryption")
	}

	// Test decryption error
	token.AccessToken = "encrypted-data"
	token.RefreshToken = "encrypted-data"
	err = token.DecryptSensitiveFields(encryption)
	if err == nil {
		t.Error("DecryptSensitiveFields() should return error with failing encryption")
	}
}

// Mock encryption that always fails for testing error cases
type mockFailingEncryption struct{}

func (m *mockFailingEncryption) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	return "", &ProviderError{
		Provider: "mock",
		Code:     "encryption_failed",
		Message:  "mock encryption failure",
	}
}

func (m *mockFailingEncryption) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	return "", &ProviderError{
		Provider: "mock",
		Code:     "decryption_failed",
		Message:  "mock decryption failure",
	}
}
