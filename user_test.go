package oauth

import (
	"testing"
	"time"
)

func TestUserIsTokenExpired(t *testing.T) {
	tests := []struct {
		name        string
		user        *User
		wantExpired bool
	}{
		{
			name: "nil expires at",
			user: &User{
				AccessToken: "token",
				ExpiresAt:   nil,
			},
			wantExpired: false,
		},
		{
			name: "token not expired",
			user: &User{
				AccessToken: "token",
				ExpiresAt:   &[]time.Time{time.Now().Add(time.Hour)}[0],
			},
			wantExpired: false,
		},
		{
			name: "token expired",
			user: &User{
				AccessToken: "token",
				ExpiresAt:   &[]time.Time{time.Now().Add(-time.Hour)}[0],
			},
			wantExpired: true,
		},
		{
			name: "token expires exactly now",
			user: &User{
				AccessToken: "token",
				ExpiresAt:   &[]time.Time{time.Now().Add(-time.Millisecond)}[0], // Expired by 1ms
			},
			wantExpired: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.user.IsTokenExpired(); got != tt.wantExpired {
				t.Errorf("User.IsTokenExpired() = %v, want %v", got, tt.wantExpired)
			}
		})
	}
}

func TestUserGetDisplayName(t *testing.T) {
	tests := []struct {
		name     string
		user     *User
		expected string
	}{
		{
			name: "name is set",
			user: &User{
				Name:      "John Doe",
				NickName:  "johnny",
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john@example.com",
			},
			expected: "John Doe",
		},
		{
			name: "nickname when no name",
			user: &User{
				Name:      "",
				NickName:  "johnny",
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john@example.com",
			},
			expected: "johnny",
		},
		{
			name: "first and last name when no name or nickname",
			user: &User{
				Name:      "",
				NickName:  "",
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john@example.com",
			},
			expected: "John Doe",
		},
		{
			name: "first name only when no last name",
			user: &User{
				Name:      "",
				NickName:  "",
				FirstName: "John",
				LastName:  "",
				Email:     "john@example.com",
			},
			expected: "John",
		},
		{
			name: "email when no display name available",
			user: &User{
				Name:      "",
				NickName:  "",
				FirstName: "",
				LastName:  "",
				Email:     "john@example.com",
			},
			expected: "john@example.com",
		},
		{
			name: "user id when nothing else available",
			user: &User{
				UserID:    "user123",
				Name:      "",
				NickName:  "",
				FirstName: "",
				LastName:  "",
				Email:     "",
			},
			expected: "user123",
		},
		{
			name: "empty when nothing available",
			user: &User{
				UserID:    "",
				Name:      "",
				NickName:  "",
				FirstName: "",
				LastName:  "",
				Email:     "",
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.user.GetDisplayName(); got != tt.expected {
				t.Errorf("User.GetDisplayName() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestUserEncryptDecryptSensitiveFields_CompleteFlow(t *testing.T) {
	// Create user with sensitive data
	user := &User{
		Provider:     "github",
		UserID:       "12345",
		Email:        "test@example.com",
		AccessToken:  "access-token-123",
		RefreshToken: "refresh-token-456",
	}

	// Test with AES encryption
	encryption := NewAESTokenEncryptionFromString("test-key-32-bytes-long-for-aes256")

	// Encrypt sensitive fields
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() error = %v", err)
	}

	// Verify tokens are encrypted (different from original)
	if user.AccessToken == "access-token-123" {
		t.Error("AccessToken should be encrypted")
	}
	if user.RefreshToken == "refresh-token-456" {
		t.Error("RefreshToken should be encrypted")
	}

	// Verify non-sensitive fields are unchanged
	if user.Provider != "github" {
		t.Error("Provider should not be changed")
	}
	if user.Email != "test@example.com" {
		t.Error("Email should not be changed")
	}

	// Decrypt sensitive fields
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("DecryptSensitiveFields() error = %v", err)
	}

	// Verify tokens are decrypted back to original values
	if user.AccessToken != "access-token-123" {
		t.Errorf("AccessToken after decrypt = %s, want %s", user.AccessToken, "access-token-123")
	}
	if user.RefreshToken != "refresh-token-456" {
		t.Errorf("RefreshToken after decrypt = %s, want %s", user.RefreshToken, "refresh-token-456")
	}

	// Verify other fields are still unchanged
	if user.Provider != "github" {
		t.Error("Provider should not be changed after decrypt")
	}
	if user.Email != "test@example.com" {
		t.Error("Email should not be changed after decrypt")
	}

	// Test with no encryption
	user2 := &User{
		AccessToken:  "access-token-123",
		RefreshToken: "refresh-token-456",
	}

	err = user2.EncryptSensitiveFields(nil)
	if err != nil {
		t.Errorf("EncryptSensitiveFields(nil) should not error, got %v", err)
	}

	// Tokens should remain unchanged when no encryption
	if user2.AccessToken != "access-token-123" {
		t.Error("AccessToken should be unchanged with nil encryption")
	}
	if user2.RefreshToken != "refresh-token-456" {
		t.Error("RefreshToken should be unchanged with nil encryption")
	}
}

func TestUserEncryptionWithEmptyTokens(t *testing.T) {
	user := &User{
		Provider:     "github",
		UserID:       "12345",
		AccessToken:  "",
		RefreshToken: "",
	}

	encryption := NewAESTokenEncryptionFromString("test-key-32-bytes-long-for-aes256")

	// Encrypt empty tokens
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("EncryptSensitiveFields() with empty tokens error = %v", err)
	}

	// Empty tokens should remain empty
	if user.AccessToken != "" {
		t.Error("Empty AccessToken should remain empty after encryption")
	}
	if user.RefreshToken != "" {
		t.Error("Empty RefreshToken should remain empty after encryption")
	}

	// Decrypt empty tokens
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("DecryptSensitiveFields() with empty tokens error = %v", err)
	}

	// Should still be empty
	if user.AccessToken != "" {
		t.Error("Empty AccessToken should remain empty after decryption")
	}
	if user.RefreshToken != "" {
		t.Error("Empty RefreshToken should remain empty after decryption")
	}
}
