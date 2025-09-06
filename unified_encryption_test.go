package oauth

import (
	"testing"

	"golang.org/x/oauth2"
)

// TestUnifiedEncryptionStrategy verifies that both User.EncryptSensitiveFields
// and EncryptingTokenSource use the same encryption logic and produce consistent results.
func TestUnifiedEncryptionStrategy(t *testing.T) {
	// Create encryption instance
	encryption := NewAESTokenEncryptionFromString("test-key-32-characters-minimum!")

	// Create test token with extra fields
	originalToken := &oauth2.Token{
		AccessToken:  "test-access-token",
		RefreshToken: "test-refresh-token",
		TokenType:    "Bearer",
	}

	// Set extra fields
	extraMap := map[string]interface{}{
		"openid":  "test-openid",
		"unionid": "test-unionid",
		"user_id": "test-user-id",
		"email":   "test@example.com",
	}
	originalToken = originalToken.WithExtra(extraMap)

	// Test 1: User.EncryptSensitiveFields should encrypt all sensitive fields
	user := &User{Token: originalToken}
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to encrypt user fields: %v", err)
	}

	// Verify main tokens are encrypted
	if user.Token.AccessToken == "test-access-token" {
		t.Error("Access token should be encrypted")
	}
	if user.Token.RefreshToken == "test-refresh-token" {
		t.Error("Refresh token should be encrypted")
	}

	// Verify extra fields are encrypted
	if openid := user.Token.Extra("openid"); openid == "test-openid" {
		t.Error("openid should be encrypted")
	}
	if unionid := user.Token.Extra("unionid"); unionid == "test-unionid" {
		t.Error("unionid should be encrypted")
	}

	// Test 2: EncryptingTokenSource should produce encrypted results (not identical, but properly encrypted)
	mockTokenSource := &mockTokenSource{token: originalToken}
	encryptingSource := &EncryptingTokenSource{
		TokenSource: mockTokenSource,
		encryption:  encryption,
	}

	encryptedToken, err := encryptingSource.Token()
	if err != nil {
		t.Fatalf("Failed to get encrypted token from source: %v", err)
	}

	// Both should be encrypted (not equal to original values)
	if encryptedToken.AccessToken == "test-access-token" {
		t.Error("TokenSource should encrypt access token")
	}
	if encryptedToken.RefreshToken == "test-refresh-token" {
		t.Error("TokenSource should encrypt refresh token")
	}
	if encryptedToken.Extra("openid") == "test-openid" {
		t.Error("TokenSource should encrypt openid")
	}
	if encryptedToken.Extra("unionid") == "test-unionid" {
		t.Error("TokenSource should encrypt unionid")
	}

	// Test that encrypted values can be decrypted back to originals
	testUser2 := &User{Token: encryptedToken}
	err = testUser2.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt token source results: %v", err)
	}

	if testUser2.Token.AccessToken != "test-access-token" {
		t.Error("TokenSource encrypted token should decrypt to original access token")
	}
	if testUser2.Token.RefreshToken != "test-refresh-token" {
		t.Error("TokenSource encrypted token should decrypt to original refresh token")
	}
	if testUser2.Token.Extra("openid") != "test-openid" {
		t.Error("TokenSource encrypted token should decrypt to original openid")
	}
	if testUser2.Token.Extra("unionid") != "test-unionid" {
		t.Error("TokenSource encrypted token should decrypt to original unionid")
	}

	// Test 3: Decryption should restore original values
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt user fields: %v", err)
	}

	if user.Token.AccessToken != "test-access-token" {
		t.Error("Decrypted access token should match original")
	}
	if user.Token.RefreshToken != "test-refresh-token" {
		t.Error("Decrypted refresh token should match original")
	}
	if user.Token.Extra("openid") != "test-openid" {
		t.Error("Decrypted openid should match original")
	}
	if user.Token.Extra("unionid") != "test-unionid" {
		t.Error("Decrypted unionid should match original")
	}
}

// TestSensitiveExtraFieldsConsistency verifies that the default sensitive fields
// are properly configured and the configuration API works correctly.
func TestSensitiveExtraFieldsConsistency(t *testing.T) {
	expectedFields := []string{"openid", "unionid", "user_id", "email"}

	currentFields := GetSensitiveExtraFields()
	if len(currentFields) != len(expectedFields) {
		t.Errorf("Expected %d sensitive fields, got %d", len(expectedFields), len(currentFields))
	}

	for i, expected := range expectedFields {
		if i >= len(currentFields) || currentFields[i] != expected {
			t.Errorf("Expected field %d to be %s, got %s", i, expected, currentFields[i])
		}
	}
}

// mockTokenSource is a simple implementation of oauth2.TokenSource for testing
type mockTokenSource struct {
	token *oauth2.Token
}

func (m *mockTokenSource) Token() (*oauth2.Token, error) {
	return m.token, nil
}

// TestIDTokenEncryptionWithoutOAuth2Token verifies that IDToken can be encrypted/decrypted
// even when the OAuth2 Token is nil (rare but possible OIDC-only scenario)
func TestIDTokenEncryptionWithoutOAuth2Token(t *testing.T) {
	// Create encryption instance
	encryption := NewAESTokenEncryptionFromString("test-key-32-characters-minimum!")

	// Create user with only IDToken, no OAuth2 token
	user := &User{
		Provider: "test-oidc",
		UserID:   "test-user-123",
		IDToken:  "test-id-token-jwt",
		Token:    nil, // No OAuth2 token
	}

	// Test encryption
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to encrypt user fields: %v", err)
	}

	// Verify IDToken is encrypted
	if user.IDToken == "test-id-token-jwt" {
		t.Error("IDToken should be encrypted even when OAuth2 Token is nil")
	}

	// Verify other fields remain unchanged
	if user.Provider != "test-oidc" {
		t.Error("Provider should not be affected by encryption")
	}
	if user.UserID != "test-user-123" {
		t.Error("UserID should not be affected by encryption")
	}

	// Test decryption
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt user fields: %v", err)
	}

	// Verify IDToken is restored
	if user.IDToken != "test-id-token-jwt" {
		t.Errorf("IDToken should be decrypted back to original value, got: %s", user.IDToken)
	}
}

// TestMixedTokenScenarios tests various combinations of Token and IDToken presence
func TestMixedTokenScenarios(t *testing.T) {
	encryption := NewAESTokenEncryptionFromString("test-key-32-characters-minimum!")

	testCases := []struct {
		name        string
		hasToken    bool
		hasIDToken  bool
		description string
	}{
		{
			name:        "Both Token and IDToken present",
			hasToken:    true,
			hasIDToken:  true,
			description: "Normal OAuth2 + OIDC scenario",
		},
		{
			name:        "Only Token present",
			hasToken:    true,
			hasIDToken:  false,
			description: "OAuth2 only scenario",
		},
		{
			name:        "Only IDToken present",
			hasToken:    false,
			hasIDToken:  true,
			description: "OIDC only scenario (rare)",
		},
		{
			name:        "Neither Token nor IDToken present",
			hasToken:    false,
			hasIDToken:  false,
			description: "Empty scenario",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user := &User{Provider: "test"}

			// Set up test data based on scenario
			if tc.hasToken {
				user.Token = &oauth2.Token{
					AccessToken:  "test-access",
					RefreshToken: "test-refresh",
				}
			}
			if tc.hasIDToken {
				user.IDToken = "test-id-token"
			}

			// Store original values for comparison
			originalAccessToken := ""
			originalRefreshToken := ""
			if user.Token != nil {
				originalAccessToken = user.Token.AccessToken
				originalRefreshToken = user.Token.RefreshToken
			}
			originalIDToken := user.IDToken

			// Test encryption
			err := user.EncryptSensitiveFields(encryption)
			if err != nil {
				t.Fatalf("Encryption failed for scenario '%s': %v", tc.description, err)
			}

			// Verify encryption worked for present fields
			if tc.hasToken && user.Token != nil {
				if originalAccessToken != "" && user.Token.AccessToken == originalAccessToken {
					t.Error("Access token should be encrypted")
				}
				if originalRefreshToken != "" && user.Token.RefreshToken == originalRefreshToken {
					t.Error("Refresh token should be encrypted")
				}
			}
			if tc.hasIDToken && user.IDToken == originalIDToken {
				t.Error("ID token should be encrypted")
			}

			// Test decryption
			err = user.DecryptSensitiveFields(encryption)
			if err != nil {
				t.Fatalf("Decryption failed for scenario '%s': %v", tc.description, err)
			}

			// Verify decryption restored original values
			if tc.hasToken && user.Token != nil {
				if user.Token.AccessToken != originalAccessToken {
					t.Errorf("Access token not restored correctly: expected '%s', got '%s'", originalAccessToken, user.Token.AccessToken)
				}
				if user.Token.RefreshToken != originalRefreshToken {
					t.Errorf("Refresh token not restored correctly: expected '%s', got '%s'", originalRefreshToken, user.Token.RefreshToken)
				}
			}
			if user.IDToken != originalIDToken {
				t.Errorf("ID token not restored correctly: expected '%s', got '%s'", originalIDToken, user.IDToken)
			}
		})
	}
}
