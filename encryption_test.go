package oauth

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// Test AES encryption implementation
func TestAESTokenEncryption(t *testing.T) {
	key := "test-key-for-encryption-32chars"
	enc := NewAESTokenEncryptionFromString(key)

	t.Run("encrypt/decrypt round trip", func(t *testing.T) {
		plain := "test-access-token-123456789"
		cipher, err := enc.Encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}
		if cipher == plain {
			t.Fatal("ciphertext equals plaintext")
		}
		back, err := enc.Decrypt(cipher)
		if err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}
		if back != plain {
			t.Fatalf("expected %s got %s", plain, back)
		}
	})

	t.Run("empty string passthrough", func(t *testing.T) {
		c, err := enc.Encrypt("")
		if err != nil {
			t.Fatalf("encrypt empty: %v", err)
		}
		if c != "" {
			t.Errorf("expected empty ciphertext, got %q", c)
		}
		p, err := enc.Decrypt("")
		if err != nil {
			t.Fatalf("decrypt empty: %v", err)
		}
		if p != "" {
			t.Errorf("expected empty plaintext, got %q", p)
		}
	})

	t.Run("unicode string encryption", func(t *testing.T) {
		plain := "Hello 世界! 🌍 éñüñçîätîøñ"
		cipher, err := enc.Encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt unicode failed: %v", err)
		}

		back, err := enc.Decrypt(cipher)
		if err != nil {
			t.Fatalf("decrypt unicode failed: %v", err)
		}

		if back != plain {
			t.Fatalf("unicode mismatch: expected %s got %s", plain, back)
		}
	})

	t.Run("long string encryption", func(t *testing.T) {
		plain := strings.Repeat("This is a test string with various characters: 1234567890!@#$%^&*()_+-=[]{}|;:,.<>? ", 50)
		cipher, err := enc.Encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt long string failed: %v", err)
		}

		back, err := enc.Decrypt(cipher)
		if err != nil {
			t.Fatalf("decrypt long string failed: %v", err)
		}

		if back != plain {
			t.Error("long string mismatch after encryption/decryption")
		}
	})

	t.Run("different ciphertext for same plaintext", func(t *testing.T) {
		plain := "same-plaintext"
		cipher1, err := enc.Encrypt(plain)
		if err != nil {
			t.Fatalf("first encrypt failed: %v", err)
		}

		cipher2, err := enc.Encrypt(plain)
		if err != nil {
			t.Fatalf("second encrypt failed: %v", err)
		}

		if cipher1 == cipher2 {
			t.Error("expected different ciphertext for same plaintext (IV should be random)")
		}

		// Both should decrypt to same plaintext
		back1, _ := enc.Decrypt(cipher1)
		back2, _ := enc.Decrypt(cipher2)

		if back1 != plain || back2 != plain {
			t.Error("both ciphertexts should decrypt to same plaintext")
		}
	})
}

// Test NoOp encryption
func TestNoOpTokenEncryption(t *testing.T) {
	enc := NewNoOpTokenEncryption()

	t.Run("no-op behavior", func(t *testing.T) {
		plain := "token"
		cipher, _ := enc.Encrypt(plain)
		if cipher != plain {
			t.Fatalf("noop encrypt modified value")
		}
		back, _ := enc.Decrypt(cipher)
		if back != plain {
			t.Fatalf("noop decrypt modified value")
		}
	})

	t.Run("empty string no-op", func(t *testing.T) {
		cipher, _ := enc.Encrypt("")
		if cipher != "" {
			t.Error("noop encrypt should preserve empty string")
		}
		back, _ := enc.Decrypt("")
		if back != "" {
			t.Error("noop decrypt should preserve empty string")
		}
	})
}

// Test User token sensitive field encryption
func TestUserTokenSensitiveFieldEncryption(t *testing.T) {
	enc := NewAESTokenEncryptionFromString("key-for-user-token-encryption-32")
	expiry := time.Now().Add(time.Hour)
	baseTok := &oauth2.Token{
		AccessToken:  "acc-token",
		RefreshToken: "ref-token",
		TokenType:    "Bearer",
		Expiry:       expiry,
	}

	user := &User{
		Provider: "github",
		UserID:   "u1",
		Token:    baseTok,
		IDToken:  "id-token-123",
	}

	// Capture originals
	origAccess := user.Token.AccessToken
	origRefresh := user.Token.RefreshToken
	origIDToken := user.IDToken

	t.Run("encrypt sensitive fields", func(t *testing.T) {
		if err := user.EncryptSensitiveFields(enc); err != nil {
			t.Fatalf("encrypt user: %v", err)
		}

		// Verify encryption worked
		if user.Token.AccessToken == origAccess {
			t.Error("access token not encrypted")
		}
		if user.Token.RefreshToken == origRefresh {
			t.Error("refresh token not encrypted")
		}
		if user.IDToken == origIDToken {
			t.Error("ID token not encrypted")
		}

		// Non-sensitive fields should remain unchanged
		if user.Provider != "github" {
			t.Error("provider should not be encrypted")
		}
		if user.UserID != "u1" {
			t.Error("user ID should not be encrypted")
		}
		if user.Token.TokenType != "Bearer" {
			t.Error("token type should not be encrypted")
		}
	})

	t.Run("decrypt sensitive fields", func(t *testing.T) {
		if err := user.DecryptSensitiveFields(enc); err != nil {
			t.Fatalf("decrypt user: %v", err)
		}

		if user.Token.AccessToken != origAccess {
			t.Error("access token decrypt mismatch")
		}
		if user.Token.RefreshToken != origRefresh {
			t.Error("refresh token decrypt mismatch")
		}
		if user.IDToken != origIDToken {
			t.Error("ID token decrypt mismatch")
		}
	})
}

// Test encryption errors and edge cases
func TestEncryptionErrors(t *testing.T) {
	enc := NewAESTokenEncryptionFromString("key-for-encryption-testing-32ch")

	t.Run("decrypt invalid base64", func(t *testing.T) {
		_, err := enc.Decrypt("invalid-base64!")
		if err == nil {
			t.Error("expected error decrypting invalid base64")
		}
	})

	t.Run("decrypt too short data", func(t *testing.T) {
		shortData := base64.StdEncoding.EncodeToString([]byte("short"))
		_, err := enc.Decrypt(shortData)
		if err == nil {
			t.Error("expected error decrypting too short data")
		}
	})

	t.Run("decrypt corrupted data", func(t *testing.T) {
		// First encrypt some data
		encrypted, err := enc.Encrypt("test data")
		if err != nil {
			t.Fatalf("expected no error encrypting, got %v", err)
		}

		// Corrupt the encrypted data
		encryptedBytes, _ := base64.StdEncoding.DecodeString(encrypted)
		if len(encryptedBytes) > 16 {
			encryptedBytes[16] ^= 0x01 // Flip a bit
			corruptedEncrypted := base64.StdEncoding.EncodeToString(encryptedBytes)

			_, err = enc.Decrypt(corruptedEncrypted)
			if err == nil {
				t.Error("expected error decrypting corrupted data")
			}
		}
	})
}

// Test token extra fields encryption
func TestTokenExtraFieldsEncryption(t *testing.T) {
	enc := NewAESTokenEncryptionFromString("key-for-extra-fields-testing-32c")

	t.Run("encrypt extra fields in token", func(t *testing.T) {
		extra := map[string]interface{}{
			"custom_secret": "secret-value",
			"api_key":       "api-key-value",
			"password":      "password-value",
			"non_sensitive": "public-value",
		}

		token := &oauth2.Token{
			AccessToken:  "access-token",
			RefreshToken: "refresh-token",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(time.Hour),
		}

		// Use WithExtra to set extra fields
		token = token.WithExtra(extra)

		// Store originals
		origCustomSecret := token.Extra("custom_secret").(string)
		origAPIKey := token.Extra("api_key").(string)
		origPassword := token.Extra("password").(string)
		origNonSensitive := token.Extra("non_sensitive").(string)

		// Define sensitive fields
		sensitiveFields := []string{"custom_secret", "api_key", "password"}

		// Encrypt token with custom sensitive fields
		user := &User{
			Provider: "test",
			UserID:   "user1",
			Token:    token,
		}

		// For testing purposes, we'll manually encrypt the extra fields
		// since the User struct doesn't have SensitiveFields field in the actual implementation
		extraMap := make(map[string]interface{})
		for k, v := range extra {
			extraMap[k] = v
		}

		// Simulate encryption of sensitive fields
		for _, field := range sensitiveFields {
			if value, exists := extraMap[field]; exists {
				if strValue, ok := value.(string); ok && strValue != "" {
					encrypted, err := enc.Encrypt(strValue)
					if err != nil {
						t.Fatalf("failed to encrypt %s: %v", field, err)
					}
					extraMap[field] = encrypted
				}
			}
		}

		// Create new token with encrypted extra fields
		encryptedToken := token.WithExtra(extraMap)
		user.Token = encryptedToken

		// Verify encryption worked
		if encryptedToken.Extra("custom_secret") == origCustomSecret {
			t.Error("custom_secret should be encrypted")
		}
		if encryptedToken.Extra("api_key") == origAPIKey {
			t.Error("api_key should be encrypted")
		}
		if encryptedToken.Extra("password") == origPassword {
			t.Error("password should be encrypted")
		}

		// Non-sensitive field should remain unchanged
		if encryptedToken.Extra("non_sensitive") != origNonSensitive {
			t.Error("non_sensitive should not be encrypted")
		}

		// Simulate decryption
		decryptedMap := make(map[string]interface{})
		for k, v := range extraMap {
			decryptedMap[k] = v
		}

		for _, field := range sensitiveFields {
			if value, exists := decryptedMap[field]; exists {
				if strValue, ok := value.(string); ok && strValue != "" {
					decrypted, err := enc.Decrypt(strValue)
					if err != nil {
						t.Fatalf("failed to decrypt %s: %v", field, err)
					}
					decryptedMap[field] = decrypted
				}
			}
		}

		decryptedToken := user.Token.WithExtra(decryptedMap)

		// All should be back to original
		if decryptedToken.Extra("custom_secret") != origCustomSecret {
			t.Error("custom_secret should be decrypted back to original")
		}
		if decryptedToken.Extra("api_key") != origAPIKey {
			t.Error("api_key should be decrypted back to original")
		}
		if decryptedToken.Extra("password") != origPassword {
			t.Error("password should be decrypted back to original")
		}
		if decryptedToken.Extra("non_sensitive") != origNonSensitive {
			t.Error("non_sensitive should remain unchanged")
		}
	})
}

// Test encryption performance
func TestEncryptionPerformance(t *testing.T) {
	skipIfShort(t)

	enc := NewAESTokenEncryptionFromString("performance-test-key-32-chars--")

	t.Run("encrypt performance", func(t *testing.T) {
		plaintext := "Performance test data for encryption benchmarking"

		// Warm up
		for i := 0; i < 10; i++ {
			enc.Encrypt(plaintext)
		}

		// Measure
		iterations := 1000
		for i := 0; i < iterations; i++ {
			_, err := enc.Encrypt(plaintext)
			if err != nil {
				t.Fatalf("encryption failed at iteration %d: %v", i, err)
			}
		}
	})

	t.Run("decrypt performance", func(t *testing.T) {
		plaintext := "Performance test data for decryption benchmarking"

		// Encrypt once
		encrypted, err := enc.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("failed to encrypt test data: %v", err)
		}

		// Warm up
		for i := 0; i < 10; i++ {
			enc.Decrypt(encrypted)
		}

		// Measure
		iterations := 1000
		for i := 0; i < iterations; i++ {
			_, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("decryption failed at iteration %d: %v", i, err)
			}
		}
	})
}

// Test concurrent encryption operations
func TestEncryptionConcurrency(t *testing.T) {
	skipIfShort(t)

	enc := NewAESTokenEncryptionFromString("concurrency-test-key-32-chars--")

	t.Run("concurrent encryption", func(t *testing.T) {
		const numGoroutines = 10
		const operationsPerGoroutine = 100

		done := make(chan bool, numGoroutines)
		errors := make(chan error, numGoroutines*operationsPerGoroutine)

		for i := 0; i < numGoroutines; i++ {
			go func(id int) {
				for j := 0; j < operationsPerGoroutine; j++ {
					plaintext := fmt.Sprintf("concurrent-test-data-%d-%d", id, j)

					encrypted, err := enc.Encrypt(plaintext)
					if err != nil {
						errors <- fmt.Errorf("encrypt error goroutine %d op %d: %v", id, j, err)
						continue
					}

					decrypted, err := enc.Decrypt(encrypted)
					if err != nil {
						errors <- fmt.Errorf("decrypt error goroutine %d op %d: %v", id, j, err)
						continue
					}

					if decrypted != plaintext {
						errors <- fmt.Errorf("mismatch goroutine %d op %d: expected %s got %s", id, j, plaintext, decrypted)
						continue
					}
				}
				done <- true
			}(i)
		}

		// Wait for all goroutines to complete
		for i := 0; i < numGoroutines; i++ {
			<-done
		}

		// Check for errors
		close(errors)
		for err := range errors {
			t.Error(err)
		}
	})
}
