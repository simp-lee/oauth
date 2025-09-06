package oauth

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// mockEncryption is a simple mock implementation for testing
type mockEncryption struct{}

func (m *mockEncryption) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	return "mock_encrypted_" + plaintext, nil
}

func (m *mockEncryption) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	// Remove the "mock_encrypted_" prefix if present (strict mode)
	if len(ciphertext) > 15 && ciphertext[:15] == "mock_encrypted_" {
		return ciphertext[15:], nil
	}
	// If no prefix, return error (strict validation)
	return "", fmt.Errorf("mock encryption: input does not have mock_encrypted_ prefix - expected encrypted data")
}

// TestTokenExtraFieldsPreservation tests that extra fields are preserved during encryption/decryption
func TestTokenExtraFieldsPreservation(t *testing.T) {
	// Create a mock encryption
	encryption := &mockEncryption{}

	// Create a token with various extra fields
	token := &oauth2.Token{
		AccessToken:  "access_token_value",
		RefreshToken: "refresh_token_value",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}

	// Add extra fields including sensitive and non-sensitive ones
	extraFields := map[string]any{
		// Sensitive fields (should be encrypted)
		"openid":  "openid_value",
		"unionid": "unionid_value",
		"user_id": "user_id_value",
		"email":   "email@example.com",

		// Non-sensitive fields (should be preserved as-is)
		"scope":             "read write",
		"token_type":        "Bearer",
		"expires_in":        3600,
		"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
		"custom_field":      "custom_value",
		"numeric_field":     12345,
		"boolean_field":     true,
		"array_field":       []string{"value1", "value2"},
	}

	token = token.WithExtra(extraFields)

	// Create user with this token
	user := &User{
		Provider: "test",
		UserID:   "test_user",
		Token:    token,
		IDToken:  "id_token_value",
	}

	// Test encryption
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to encrypt fields: %v", err)
	}

	// Verify sensitive fields are encrypted
	if user.Token.Extra("openid").(string) != "mock_encrypted_openid_value" {
		t.Errorf("openid field was not encrypted properly")
	}
	if user.Token.Extra("email").(string) != "mock_encrypted_email@example.com" {
		t.Errorf("email field was not encrypted properly")
	}

	// Verify non-sensitive fields are preserved
	if user.Token.Extra("scope").(string) != "read write" {
		t.Errorf("scope field was lost or modified")
	}
	if user.Token.Extra("expires_in").(int) != 3600 {
		t.Errorf("expires_in field was lost or modified")
	}
	if user.Token.Extra("custom_field").(string) != "custom_value" {
		t.Errorf("custom_field was lost or modified")
	}
	if user.Token.Extra("boolean_field").(bool) != true {
		t.Errorf("boolean_field was lost or modified")
	}

	// Test decryption
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt fields: %v", err)
	}

	// Verify sensitive fields are decrypted back to original values
	if user.Token.Extra("openid").(string) != "openid_value" {
		t.Errorf("openid field was not decrypted properly")
	}
	if user.Token.Extra("email").(string) != "email@example.com" {
		t.Errorf("email field was not decrypted properly")
	}

	// Verify non-sensitive fields are still preserved after decryption
	if user.Token.Extra("scope").(string) != "read write" {
		t.Errorf("scope field was lost after decryption")
	}
	if user.Token.Extra("expires_in").(int) != 3600 {
		t.Errorf("expires_in field was lost after decryption")
	}
	if user.Token.Extra("custom_field").(string) != "custom_value" {
		t.Errorf("custom_field was lost after decryption")
	}
	if user.Token.Extra("boolean_field").(bool) != true {
		t.Errorf("boolean_field was lost after decryption")
	}

	// Verify array field is preserved
	arrayField := user.Token.Extra("array_field")
	if arrayField == nil {
		t.Errorf("array_field was lost")
	} else if arr, ok := arrayField.([]string); !ok || len(arr) != 2 || arr[0] != "value1" || arr[1] != "value2" {
		t.Errorf("array_field was corrupted: %v", arrayField)
	}
}

// TestTokenExtraFieldsWithNilToken tests behavior with nil token
func TestTokenExtraFieldsWithNilToken(t *testing.T) {
	encryption := &mockEncryption{}

	user := &User{
		Provider: "test",
		UserID:   "test_user",
		Token:    nil, // nil token
	}

	// Should not error with nil token
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Errorf("EncryptSensitiveFields should not error with nil token: %v", err)
	}

	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Errorf("DecryptSensitiveFields should not error with nil token: %v", err)
	}
}

// TestTokenExtraFieldsWithEmptyExtra tests behavior with token that has no extra fields
func TestTokenExtraFieldsWithEmptyExtra(t *testing.T) {
	encryption := &mockEncryption{}

	token := &oauth2.Token{
		AccessToken:  "access_token_value",
		RefreshToken: "refresh_token_value",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}
	// No extra fields added

	user := &User{
		Provider: "test",
		UserID:   "test_user",
		Token:    token,
	}

	// Should not error with empty extra fields
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Errorf("EncryptSensitiveFields should not error with empty extra: %v", err)
	}

	// Verify main token fields are still encrypted
	if user.Token.AccessToken != "mock_encrypted_access_token_value" {
		t.Errorf("Access token was not encrypted: got %s", user.Token.AccessToken)
	}

	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Errorf("DecryptSensitiveFields should not error with empty extra: %v", err)
	}

	// Verify main token fields are decrypted back
	if user.Token.AccessToken != "access_token_value" {
		t.Errorf("Access token was not decrypted: got %s", user.Token.AccessToken)
	}
}

// TestWeChatTokenExtraFieldsPreservation specifically tests WeChat-style tokens
// which typically have many extra fields that should not be lost during encryption
func TestWeChatTokenExtraFieldsPreservation(t *testing.T) {
	encryption := &mockEncryption{}

	// Create a token simulating WeChat OAuth response
	token := &oauth2.Token{
		AccessToken:  "wechat_access_token",
		RefreshToken: "wechat_refresh_token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(2 * time.Hour),
	}

	// WeChat typically returns many extra fields
	wechatExtraFields := map[string]any{
		// Sensitive fields that should be encrypted
		"openid":  "wx_openid_12345",
		"unionid": "wx_unionid_67890",

		// WeChat-specific fields that should be preserved
		"scope":         "snsapi_userinfo,snsapi_base",
		"session_key":   "wechat_session_key_abc123",
		"expires_in":    7200,
		"refresh_token": "wechat_refresh_specific_token",

		// Additional provider fields
		"platform":       "wechat",
		"country":        "CN",
		"province":       "Beijing",
		"city":           "Haidian",
		"language":       "zh_CN",
		"privilege":      []string{"PRIVILEGE1", "PRIVILEGE2"},
		"headimgurl":     "https://example.com/avatar.jpg",
		"subscribe":      1,
		"subscribe_time": 1642089600,
	}

	token = token.WithExtra(wechatExtraFields)

	user := &User{
		Provider: "wechat",
		UserID:   "wechat_user_123",
		Token:    token,
	}

	// Encrypt sensitive fields
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to encrypt WeChat token fields: %v", err)
	}

	// Verify sensitive fields are encrypted
	if user.Token.Extra("openid").(string) != "mock_encrypted_wx_openid_12345" {
		t.Errorf("WeChat openid was not encrypted properly")
	}
	if user.Token.Extra("unionid").(string) != "mock_encrypted_wx_unionid_67890" {
		t.Errorf("WeChat unionid was not encrypted properly")
	}

	// Verify all WeChat-specific fields are preserved
	wechatSpecificFields := map[string]any{
		"scope":          "snsapi_userinfo,snsapi_base",
		"session_key":    "wechat_session_key_abc123",
		"expires_in":     7200,
		"platform":       "wechat",
		"country":        "CN",
		"province":       "Beijing",
		"city":           "Haidian",
		"language":       "zh_CN",
		"headimgurl":     "https://example.com/avatar.jpg",
		"subscribe":      1,
		"subscribe_time": 1642089600,
	}

	for field, expected := range wechatSpecificFields {
		actual := user.Token.Extra(field)
		if actual != expected {
			t.Errorf("WeChat field %s was lost or modified: expected %v, got %v", field, expected, actual)
		}
	}

	// Verify array field is preserved
	privilege := user.Token.Extra("privilege")
	if privilege == nil {
		t.Errorf("WeChat privilege field was lost")
	} else if arr, ok := privilege.([]string); !ok || len(arr) != 2 || arr[0] != "PRIVILEGE1" || arr[1] != "PRIVILEGE2" {
		t.Errorf("WeChat privilege field was corrupted: %v", privilege)
	}

	// Decrypt and verify everything is restored
	err = user.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt WeChat token fields: %v", err)
	}

	// Verify sensitive fields are decrypted
	if user.Token.Extra("openid").(string) != "wx_openid_12345" {
		t.Errorf("WeChat openid was not decrypted properly")
	}
	if user.Token.Extra("unionid").(string) != "wx_unionid_67890" {
		t.Errorf("WeChat unionid was not decrypted properly")
	}

	// Verify all WeChat fields are still there after decryption
	for field, expected := range wechatSpecificFields {
		actual := user.Token.Extra(field)
		if actual != expected {
			t.Errorf("WeChat field %s was lost after decryption: expected %v, got %v", field, expected, actual)
		}
	}
}
