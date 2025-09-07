package oauth

import (
	"reflect"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestUser(t *testing.T) {
	t.Run("basic user creation", func(t *testing.T) {
		token := createTestToken(nil)
		user := &User{
			Provider: "test",
			UserID:   "user123",
			Email:    "test@example.com",
			Name:     "Test User",
			Token:    token,
		}

		if user.Provider != "test" {
			t.Errorf("Expected provider 'test', got %s", user.Provider)
		}
		if user.UserID != "user123" {
			t.Errorf("Expected UserID 'user123', got %s", user.UserID)
		}
		if user.Email != "test@example.com" {
			t.Errorf("Expected Email 'test@example.com', got %s", user.Email)
		}
		if user.Name != "Test User" {
			t.Errorf("Expected Name 'Test User', got %s", user.Name)
		}
		if user.Token != token {
			t.Error("Expected token to match")
		}
	})

	t.Run("user with extra fields", func(t *testing.T) {
		extraFields := map[string]interface{}{
			"custom_field": "custom_value",
			"metadata":     map[string]string{"key": "value"},
		}

		user := createTestUser("test", "user123", extraFields)

		if user.Token.Extra("custom_field") != "custom_value" {
			t.Error("Expected custom field to be preserved")
		}
	})
}

func TestUserEncryption(t *testing.T) {
	encryption := &mockEncryption{}

	t.Run("encrypt sensitive fields", func(t *testing.T) {
		token := createTestToken(map[string]interface{}{
			"openid":      "test-openid",
			"unionid":     "test-unionid",
			"email":       "test@example.com",
			"custom_safe": "not-encrypted",
		})

		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    token,
		}

		// Encrypt sensitive fields
		err := user.encryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to encrypt sensitive fields: %v", err)
		}

		// Check that sensitive fields are encrypted
		openid := user.Token.Extra("openid").(string)
		if openid == "test-openid" {
			t.Error("Expected openid to be encrypted")
		}
		if len(openid) < 7 || openid[:7] != "enc:v1:" {
			t.Error("Expected openid to have encryption prefix")
		}

		unionid := user.Token.Extra("unionid").(string)
		if unionid == "test-unionid" {
			t.Error("Expected unionid to be encrypted")
		}

		// Check that non-sensitive fields are not encrypted
		customSafe := user.Token.Extra("custom_safe").(string)
		if customSafe != "not-encrypted" {
			t.Error("Expected non-sensitive field to remain unencrypted")
		}
	})

	t.Run("decrypt sensitive fields", func(t *testing.T) {
		// Create encrypted token
		encryptedToken := &oauth2.Token{
			AccessToken:  "enc:v1:" + "ZW5jcnlwdGVkLWFjY2Vzcy10b2tlbg==", // base64 of "encrypted-access-token"
			RefreshToken: "enc:v1:" + "ZW5jcnlwdGVkLXJlZnJlc2gtdG9rZW4=", // base64 of "encrypted-refresh-token"
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour),
		}

		extraFields := map[string]interface{}{
			"openid":  "enc:v1:" + "ZW5jcnlwdGVkLW9wZW5pZA==", // base64 of "encrypted-openid"
			"unionid": "enc:v1:" + "ZW5jcnlwdGVkLXVuaW9uaWQ=", // base64 of "encrypted-unionid"
		}
		encryptedToken = encryptedToken.WithExtra(extraFields)

		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    encryptedToken,
		}

		// Decrypt sensitive fields
		err := user.decryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to decrypt sensitive fields: %v", err)
		}

		// Check that fields are decrypted
		if user.Token.AccessToken != "encrypted-access-token" {
			t.Errorf("Expected decrypted access token, got %s", user.Token.AccessToken)
		}

		if user.Token.RefreshToken != "encrypted-refresh-token" {
			t.Errorf("Expected decrypted refresh token, got %s", user.Token.RefreshToken)
		}

		openid := user.Token.Extra("openid").(string)
		if openid != "encrypted-openid" {
			t.Errorf("Expected decrypted openid, got %s", openid)
		}

		unionid := user.Token.Extra("unionid").(string)
		if unionid != "encrypted-unionid" {
			t.Errorf("Expected decrypted unionid, got %s", unionid)
		}
	})

	t.Run("handle nil token", func(t *testing.T) {
		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    nil,
		}

		err := user.encryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Errorf("Expected no error with nil token, got %v", err)
		}

		err = user.decryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Errorf("Expected no error with nil token, got %v", err)
		}
	})
}

func TestTokenExtraFieldsPreservation(t *testing.T) {
	encryption := &mockEncryption{}

	t.Run("preserve non-sensitive extra fields", func(t *testing.T) {
		token := createTestToken(map[string]interface{}{
			// Sensitive fields (should be encrypted)
			"openid":  "test-openid",
			"unionid": "test-unionid",
			"email":   "test@example.com",

			// Non-sensitive fields (should be preserved)
			"custom_scope":     "read write admin",
			"custom_expires":   7200,
			"custom_verified":  true,
			"custom_metadata":  map[string]string{"app": "test", "version": "1.0"},
			"custom_tags":      []string{"user", "premium"},
			"custom_timestamp": "2024-01-01T00:00:00Z",
		})

		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    token,
		}

		// Store original non-sensitive values
		originalScope := token.Extra("custom_scope")
		originalExpires := token.Extra("custom_expires")
		originalVerified := token.Extra("custom_verified")
		originalMetadata := token.Extra("custom_metadata")
		originalTags := token.Extra("custom_tags")
		originalTimestamp := token.Extra("custom_timestamp")

		// Encrypt sensitive fields
		err := user.encryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to encrypt: %v", err)
		}

		// Verify non-sensitive fields are unchanged
		if !reflect.DeepEqual(user.Token.Extra("custom_scope"), originalScope) {
			t.Error("custom_scope was modified during encryption")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_expires"), originalExpires) {
			t.Error("custom_expires was modified during encryption")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_verified"), originalVerified) {
			t.Error("custom_verified was modified during encryption")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_metadata"), originalMetadata) {
			t.Error("custom_metadata was modified during encryption")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_tags"), originalTags) {
			t.Error("custom_tags was modified during encryption")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_timestamp"), originalTimestamp) {
			t.Error("custom_timestamp was modified during encryption")
		}

		// Decrypt and verify preservation
		err = user.decryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to decrypt: %v", err)
		}

		// Verify all fields are still correct
		if !reflect.DeepEqual(user.Token.Extra("custom_scope"), originalScope) {
			t.Error("custom_scope was modified during decrypt")
		}
		if user.Token.Extra("openid") != "test-openid" {
			t.Error("openid was not properly decrypted")
		}
	})

	t.Run("handle empty extra fields", func(t *testing.T) {
		token := &oauth2.Token{
			AccessToken:  "test-access-token",
			RefreshToken: "test-refresh-token",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour),
		}
		// No extra fields

		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    token,
		}

		err := user.encryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to encrypt with empty extra: %v", err)
		}

		err = user.decryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to decrypt with empty extra: %v", err)
		}
	})
}

func TestSensitiveFieldsConfiguration(t *testing.T) {
	// Save original configuration
	originalFields := GetSensitiveExtraFields()
	defer SetSensitiveExtraFields(originalFields)

	t.Run("default sensitive fields", func(t *testing.T) {
		fields := GetSensitiveExtraFields()
		expected := []string{"openid", "unionid", "user_id", "email"}

		if !reflect.DeepEqual(fields, expected) {
			t.Errorf("Expected default fields %v, got %v", expected, fields)
		}
	})

	t.Run("custom sensitive fields", func(t *testing.T) {
		customFields := []string{"openid", "session_key", "phone"}
		SetSensitiveExtraFields(customFields)

		fields := GetSensitiveExtraFields()
		if !reflect.DeepEqual(fields, customFields) {
			t.Errorf("Expected custom fields %v, got %v", customFields, fields)
		}
	})

	t.Run("empty sensitive fields", func(t *testing.T) {
		SetSensitiveExtraFields([]string{})

		fields := GetSensitiveExtraFields()
		if len(fields) != 0 {
			t.Errorf("Expected empty fields, got %v", fields)
		}
	})

	t.Run("encryption respects configuration", func(t *testing.T) {
		// Set custom sensitive fields
		SetSensitiveExtraFields([]string{"custom_sensitive"})

		encryption := &mockEncryption{}
		token := createTestToken(map[string]interface{}{
			"openid":           "should-not-encrypt", // Not in sensitive list anymore
			"custom_sensitive": "should-encrypt",     // In custom sensitive list
		})

		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    token,
		}

		err := user.encryptSensitiveFields(encryption, nil)
		if err != nil {
			t.Fatalf("Failed to encrypt: %v", err)
		}

		// openid should not be encrypted
		openid := user.Token.Extra("openid").(string)
		if openid != "should-not-encrypt" {
			t.Error("openid should not be encrypted with custom configuration")
		}

		// custom_sensitive should be encrypted
		customSensitive := user.Token.Extra("custom_sensitive").(string)
		if customSensitive == "should-encrypt" {
			t.Error("custom_sensitive should be encrypted")
		}
		if len(customSensitive) < 7 || customSensitive[:7] != "enc:v1:" {
			t.Error("custom_sensitive should have encryption prefix")
		}
	})
}

func TestUserValidation(t *testing.T) {
	t.Run("valid user", func(t *testing.T) {
		user := createTestUser("test", "user123", nil)

		if user.Provider == "" {
			t.Error("Expected provider to be set")
		}
		if user.UserID == "" {
			t.Error("Expected UserID to be set")
		}
		if user.Token == nil {
			t.Error("Expected token to be set")
		}
	})

	t.Run("user with minimal fields", func(t *testing.T) {
		user := &User{
			Provider: "test",
			UserID:   "user123",
		}

		// Should be valid even without email, name, or token
		if user.Provider != "test" {
			t.Error("Provider should be preserved")
		}
		if user.UserID != "user123" {
			t.Error("UserID should be preserved")
		}
	})
}

func TestUserMethods(t *testing.T) {
	t.Run("IsTokenExpired", func(t *testing.T) {
		// Test with valid token (not expired)
		futureTime := time.Now().Add(1 * time.Hour)
		validToken := &oauth2.Token{
			AccessToken: "valid-token",
			Expiry:      futureTime,
		}
		user := &User{
			Provider: "test",
			UserID:   "user123",
			Token:    validToken,
		}

		if user.IsTokenExpired() {
			t.Error("Expected token to not be expired")
		}

		// Test with expired token
		pastTime := time.Now().Add(-1 * time.Hour)
		expiredToken := &oauth2.Token{
			AccessToken: "expired-token",
			Expiry:      pastTime,
		}
		user.Token = expiredToken

		if !user.IsTokenExpired() {
			t.Error("Expected token to be expired")
		}

		// Test with nil token
		user.Token = nil
		if !user.IsTokenExpired() {
			t.Error("Expected nil token to be considered expired")
		}

		// Test with zero expiry (never expires)
		neverExpiresToken := &oauth2.Token{
			AccessToken: "never-expires",
			// Zero time means never expires
		}
		user.Token = neverExpiresToken

		if user.IsTokenExpired() {
			t.Error("Expected token with zero expiry to not be expired")
		}
	})

	t.Run("GetDisplayName", func(t *testing.T) {
		// Test with full name
		user := &User{
			Provider: "test",
			UserID:   "user123",
			Name:     "John Doe",
			Email:    "john@example.com",
		}

		if user.GetDisplayName() != "John Doe" {
			t.Errorf("Expected display name 'John Doe', got %s", user.GetDisplayName())
		}

		// Test with first and last name (no full name)
		user.Name = ""
		user.FirstName = "John"
		user.LastName = "Doe"

		if user.GetDisplayName() != "John Doe" {
			t.Errorf("Expected display name 'John Doe', got %s", user.GetDisplayName())
		}

		// Test with only first name
		user.LastName = ""
		if user.GetDisplayName() != "John" {
			t.Errorf("Expected display name 'John', got %s", user.GetDisplayName())
		}

		// Test with nickname
		user.FirstName = ""
		user.NickName = "Johnny"
		if user.GetDisplayName() != "Johnny" {
			t.Errorf("Expected display name 'Johnny', got %s", user.GetDisplayName())
		}

		// Test with email fallback
		user.NickName = ""
		if user.GetDisplayName() != "john@example.com" {
			t.Errorf("Expected display name 'john@example.com', got %s", user.GetDisplayName())
		}

		// Test with UserID fallback
		user.Email = ""
		if user.GetDisplayName() != "user123" {
			t.Errorf("Expected display name 'user123', got %s", user.GetDisplayName())
		}

		// Test with empty everything
		user.UserID = ""
		if user.GetDisplayName() != "" {
			t.Errorf("Expected empty display name, got %s", user.GetDisplayName())
		}
	})
}
