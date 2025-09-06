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

// TestSensitiveExtraFieldsConsistency verifies that the SensitiveExtraFields
// constant is used consistently across the codebase.
func TestSensitiveExtraFieldsConsistency(t *testing.T) {
	expectedFields := []string{"openid", "unionid", "user_id", "email"}

	if len(SensitiveExtraFields) != len(expectedFields) {
		t.Errorf("Expected %d sensitive fields, got %d", len(expectedFields), len(SensitiveExtraFields))
	}

	for i, expected := range expectedFields {
		if i >= len(SensitiveExtraFields) || SensitiveExtraFields[i] != expected {
			t.Errorf("Expected field %d to be %s, got %s", i, expected, SensitiveExtraFields[i])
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
