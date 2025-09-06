package oauth

import (
	"net/url"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/oauth2"
)

// TestTokenExtraFieldsComprehensive tests comprehensive scenarios for token extra field preservation
func TestTokenExtraFieldsComprehensive(t *testing.T) {
	encryption := &mockEncryption{}

	t.Run("CustomNonSensitiveFields", func(t *testing.T) {
		// Test: Original token contains custom additional fields (non-sensitive) ->
		// encrypt/decrypt should preserve them with unchanged values

		token := &oauth2.Token{
			AccessToken:  "access_token_value",
			RefreshToken: "refresh_token_value",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour),
		}

		extraFields := map[string]any{
			// Sensitive fields (should be encrypted)
			"openid":  "test_openid",
			"unionid": "test_unionid",
			"email":   "test@example.com",

			// Custom non-sensitive fields (should be preserved unchanged)
			"custom_scope":     "read write admin",
			"custom_expires":   7200,
			"custom_verified":  true,
			"custom_metadata":  map[string]string{"app": "test", "version": "1.0"},
			"custom_tags":      []string{"user", "premium"},
			"custom_timestamp": "2024-01-01T00:00:00Z",
		}
		token = token.WithExtra(extraFields)

		user := &User{
			Provider: "custom",
			UserID:   "test_user",
			Token:    token,
		}

		// Store original non-sensitive values
		originalScope := user.Token.Extra("custom_scope").(string)
		originalExpires := user.Token.Extra("custom_expires").(int)
		originalVerified := user.Token.Extra("custom_verified").(bool)
		originalMetadata := user.Token.Extra("custom_metadata").(map[string]string)
		originalTags := user.Token.Extra("custom_tags").([]string)
		originalTimestamp := user.Token.Extra("custom_timestamp").(string)

		// Encrypt
		err := user.EncryptSensitiveFields(encryption)
		if err != nil {
			t.Fatalf("Failed to encrypt: %v", err)
		}

		// Verify sensitive fields are encrypted
		if user.Token.Extra("openid").(string) != "mock_encrypted_test_openid" {
			t.Error("openid should be encrypted")
		}
		if user.Token.Extra("email").(string) != "mock_encrypted_test@example.com" {
			t.Error("email should be encrypted")
		}

		// Verify non-sensitive fields are unchanged
		if user.Token.Extra("custom_scope").(string) != originalScope {
			t.Error("custom_scope should be preserved unchanged")
		}
		if user.Token.Extra("custom_expires").(int) != originalExpires {
			t.Error("custom_expires should be preserved unchanged")
		}
		if user.Token.Extra("custom_verified").(bool) != originalVerified {
			t.Error("custom_verified should be preserved unchanged")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_metadata"), originalMetadata) {
			t.Error("custom_metadata should be preserved unchanged")
		}
		if !reflect.DeepEqual(user.Token.Extra("custom_tags"), originalTags) {
			t.Error("custom_tags should be preserved unchanged")
		}
		if user.Token.Extra("custom_timestamp").(string) != originalTimestamp {
			t.Error("custom_timestamp should be preserved unchanged")
		}

		// Decrypt
		err = user.DecryptSensitiveFields(encryption)
		if err != nil {
			t.Fatalf("Failed to decrypt: %v", err)
		}

		// Verify sensitive fields are decrypted back to original
		if user.Token.Extra("openid").(string) != "test_openid" {
			t.Error("openid should be decrypted back to original")
		}
		if user.Token.Extra("email").(string) != "test@example.com" {
			t.Error("email should be decrypted back to original")
		}

		// Verify non-sensitive fields still unchanged after full cycle
		if user.Token.Extra("custom_scope").(string) != originalScope {
			t.Error("custom_scope should still be preserved after decrypt")
		}
		if user.Token.Extra("custom_expires").(int) != originalExpires {
			t.Error("custom_expires should still be preserved after decrypt")
		}
	})

	t.Run("URLValuesScenario", func(t *testing.T) {
		// Test: url.Values scenario (form-encoded token)

		// Create a token and manually set its raw field to url.Values
		token := &oauth2.Token{
			AccessToken: "access_token",
			TokenType:   "Bearer",
		}

		// Simulate oauth2 library setting raw field as url.Values (form-encoded response)
		values := url.Values{
			"openid":     []string{"form_openid_value"},
			"scope":      []string{"read", "write"}, // Multiple values
			"expires_in": []string{"3600"},
			"custom_app": []string{"my_app"},
		}

		// Use reflection to set the private raw field to url.Values
		tokenValue := reflect.ValueOf(token).Elem()
		rawField := tokenValue.FieldByName("raw")
		reflect.NewAt(rawField.Type(), unsafe.Pointer(rawField.UnsafeAddr())).Elem().Set(reflect.ValueOf(values))

		user := &User{
			Provider: "url_values_test",
			UserID:   "test_user",
			Token:    token,
		}

		// Verify initial state
		if user.Token.Extra("openid").(string) != "form_openid_value" {
			t.Error("Initial openid value should be accessible")
		}
		// Note: oauth2.Token.Extra() returns the first value for url.Values with multiple values
		if user.Token.Extra("scope").(string) != "read" { // First value
			t.Error("Initial scope should return first value")
		}

		// Encrypt
		err := user.EncryptSensitiveFields(encryption)
		if err != nil {
			t.Fatalf("Failed to encrypt url.Values token: %v", err)
		}

		// Verify openid is encrypted, others preserved
		if user.Token.Extra("openid").(string) != "mock_encrypted_form_openid_value" {
			t.Error("openid should be encrypted")
		}
		if user.Token.Extra("custom_app").(string) != "my_app" {
			t.Error("custom_app should be preserved")
		}

		// Decrypt
		err = user.DecryptSensitiveFields(encryption)
		if err != nil {
			t.Fatalf("Failed to decrypt url.Values token: %v", err)
		}

		// Verify everything is back to original
		if user.Token.Extra("openid").(string) != "form_openid_value" {
			t.Error("openid should be decrypted back to original")
		}
		if user.Token.Extra("custom_app").(string) != "my_app" {
			t.Error("custom_app should still be preserved")
		}
	})

	t.Run("UnknownRawTypeHandling", func(t *testing.T) {
		// Test: Handle unknown type in raw field

		token := &oauth2.Token{
			AccessToken: "test_access",
		}

		// Set raw field to an unexpected type
		tokenValue := reflect.ValueOf(token).Elem()
		rawField := tokenValue.FieldByName("raw")
		unexpectedValue := []int{1, 2, 3} // Neither map[string]any nor url.Values
		reflect.NewAt(rawField.Type(), unsafe.Pointer(rawField.UnsafeAddr())).Elem().Set(reflect.ValueOf(&unexpectedValue))

		user := &User{
			Provider: "unknown_type_test",
			UserID:   "test_user",
			Token:    token,
		}

		// Should return error for unknown type (this is correct behavior)
		err := user.EncryptSensitiveFields(encryption)
		if err == nil {
			t.Fatal("Should return error for unknown raw type")
		}

		// Error should mention the unexpected type
		expectedMsg := "unexpected type"
		if !contains(err.Error(), expectedMsg) {
			t.Errorf("Error should mention unexpected type, got: %v", err)
		}
	})
}

// TestConfigurableSensitiveFields tests the configurable sensitive fields functionality
func TestConfigurableSensitiveFields(t *testing.T) {
	encryption := &mockEncryption{}

	// Store original state to restore later
	originalFields := GetSensitiveExtraFields()
	defer func() {
		SetSensitiveExtraFields(originalFields)
	}()

	t.Run("CustomSensitiveFieldsList", func(t *testing.T) {
		// Configure to only encrypt openid and session_key
		SetSensitiveExtraFields([]string{"openid", "session_key"})

		token := &oauth2.Token{
			AccessToken: "test_access",
		}

		extraFields := map[string]any{
			"openid":      "should_be_encrypted",
			"session_key": "should_be_encrypted",
			"email":       "should_not_be_encrypted", // email is not in our custom list
			"unionid":     "should_not_be_encrypted", // unionid is not in our custom list
		}
		token = token.WithExtra(extraFields)

		user := &User{
			Provider: "custom_fields_test",
			UserID:   "test_user",
			Token:    token,
		}

		err := user.EncryptSensitiveFields(encryption)
		if err != nil {
			t.Fatalf("Failed to encrypt: %v", err)
		}

		// Only openid and session_key should be encrypted
		if user.Token.Extra("openid").(string) != "mock_encrypted_should_be_encrypted" {
			t.Error("openid should be encrypted")
		}
		if user.Token.Extra("session_key").(string) != "mock_encrypted_should_be_encrypted" {
			t.Error("session_key should be encrypted")
		}

		// email and unionid should NOT be encrypted (they're not in our custom list)
		if user.Token.Extra("email").(string) != "should_not_be_encrypted" {
			t.Error("email should NOT be encrypted with custom config")
		}
		if user.Token.Extra("unionid").(string) != "should_not_be_encrypted" {
			t.Error("unionid should NOT be encrypted with custom config")
		}
	})

	t.Run("EmptySensitiveFieldsList", func(t *testing.T) {
		// Configure to encrypt no extra fields
		SetSensitiveExtraFields([]string{})

		token := &oauth2.Token{
			AccessToken: "test_access",
		}

		extraFields := map[string]any{
			"openid": "should_not_be_encrypted",
			"email":  "should_not_be_encrypted",
		}
		token = token.WithExtra(extraFields)

		user := &User{
			Provider: "no_extra_encryption_test",
			UserID:   "test_user",
			Token:    token,
		}

		err := user.EncryptSensitiveFields(encryption)
		if err != nil {
			t.Fatalf("Failed to encrypt: %v", err)
		}

		// Access token should still be encrypted
		if user.Token.AccessToken != "mock_encrypted_test_access" {
			t.Error("AccessToken should still be encrypted")
		}

		// But no extra fields should be encrypted
		if user.Token.Extra("openid").(string) != "should_not_be_encrypted" {
			t.Error("openid should NOT be encrypted when list is empty")
		}
		if user.Token.Extra("email").(string) != "should_not_be_encrypted" {
			t.Error("email should NOT be encrypted when list is empty")
		}
	})

	t.Run("ThreadSafeConfiguration", func(t *testing.T) {
		// Test that the configuration is thread-safe
		done := make(chan bool, 2)

		go func() {
			for i := 0; i < 100; i++ {
				SetSensitiveExtraFields([]string{"field1", "field2"})
				fields := GetSensitiveExtraFields()
				if len(fields) != 2 {
					t.Errorf("Expected 2 fields, got %d", len(fields))
				}
			}
			done <- true
		}()

		go func() {
			for i := 0; i < 100; i++ {
				SetSensitiveExtraFields([]string{"field3"})
				fields := GetSensitiveExtraFields()
				if len(fields) != 1 {
					t.Errorf("Expected 1 field, got %d", len(fields))
				}
			}
			done <- true
		}()

		<-done
		<-done
	})
}

// TestErrorHandlerIntegration tests error handler integration
func TestErrorHandlerIntegration(t *testing.T) {
	encryption := &mockEncryption{}

	t.Run("ErrorHandlerOptional", func(t *testing.T) {
		token := &oauth2.Token{AccessToken: "test"}
		user := &User{Token: token}

		// Should work fine without error handler
		err := user.EncryptSensitiveFields(encryption)
		if err != nil {
			t.Errorf("Should work without error handler: %v", err)
		}

		// Should work fine with nil error handler
		err = user.EncryptSensitiveFields(encryption)
		if err != nil {
			t.Errorf("Should work with nil error handler: %v", err)
		}
	})
}

// Helper function to check if a string contains a substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > len(substr) && (s[:len(substr)] == substr || s[len(s)-len(substr):] == substr ||
			containsAt(s, substr))))
}

func containsAt(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
