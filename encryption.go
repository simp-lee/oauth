package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

// TokenEncryption defines the interface for token encryption operations.
type TokenEncryption interface {
	// Encrypt encrypts a plaintext token and returns the base64-encoded ciphertext.
	Encrypt(plaintext string) (string, error)
	// Decrypt decrypts a base64-encoded ciphertext and returns the plaintext token.
	Decrypt(ciphertext string) (string, error)
}

// AESTokenEncryption implements token encryption using AES-256-GCM.
type AESTokenEncryption struct {
	key []byte
}

// NewAESTokenEncryption creates a new AES token encryption instance.
// The key should be 32 bytes for AES-256. If a shorter key is provided,
// it will be hashed with SHA-256 to generate a 32-byte key.
func NewAESTokenEncryption(key []byte) *AESTokenEncryption {
	// Ensure we have a 32-byte key for AES-256
	if len(key) != 32 {
		hash := sha256.Sum256(key)
		key = hash[:]
	}

	return &AESTokenEncryption{
		key: key,
	}
}

// NewAESTokenEncryptionFromString creates a new AES token encryption instance from a string key.
func NewAESTokenEncryptionFromString(keyString string) *AESTokenEncryption {
	return NewAESTokenEncryption([]byte(keyString))
}

// Encrypt encrypts a plaintext token using AES-256-GCM and returns base64-encoded result with version prefix.
// If the input is already encrypted (has the "enc:v1:" prefix), it returns the input unchanged.
func (e *AESTokenEncryption) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil // Don't encrypt empty strings
	}

	// Check if already encrypted (has our encryption prefix)
	if strings.HasPrefix(plaintext, "enc:v1:") || strings.HasPrefix(plaintext, "enc:") {
		return plaintext, nil // Already encrypted, return as-is
	}

	// Create cipher block
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher block: %w", err)
	}

	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM mode: %w", err)
	}

	// Generate random nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt the plaintext
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	// Return with versioned encryption prefix and base64-encoded result
	encoded := base64.RawURLEncoding.EncodeToString(ciphertext)
	return "enc:v1:" + encoded, nil
}

// Decrypt decrypts a base64-encoded ciphertext using AES-256-GCM.
// Handles versioned ("enc:v1:"), legacy ("enc:") and non-prefixed encrypted data.
func (e *AESTokenEncryption) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil // Don't decrypt empty strings
	}

	// Handle versioned encrypted data (preferred)
	if strings.HasPrefix(ciphertext, "enc:v1:") {
		ciphertext = strings.TrimPrefix(ciphertext, "enc:v1:")
	} else if strings.HasPrefix(ciphertext, "enc:") {
		// Handle legacy prefixed data
		ciphertext = strings.TrimPrefix(ciphertext, "enc:")
	}
	// Non-prefixed data is handled as-is for backward compatibility

	// Decode from base64 (RawURLEncoding for URL-safe tokens)
	data, err := base64.RawURLEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("failed to decode base64: %w", err)
	}

	// Create cipher block
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher block: %w", err)
	}

	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM mode: %w", err)
	}

	// Check minimum length
	if len(data) < gcm.NonceSize() {
		return "", fmt.Errorf("ciphertext too short")
	}

	// Extract nonce and ciphertext
	nonce := data[:gcm.NonceSize()]
	ciphertextBytes := data[gcm.NonceSize():]

	// Decrypt
	plaintext, err := gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt: %w", err)
	}

	return string(plaintext), nil
}

// NoOpTokenEncryption is a no-operation implementation that doesn't encrypt tokens.
// Useful for testing or when encryption is not desired.
type NoOpTokenEncryption struct{}

// NewNoOpTokenEncryption creates a new no-operation token encryption instance.
func NewNoOpTokenEncryption() *NoOpTokenEncryption {
	return &NoOpTokenEncryption{}
}

// Encrypt returns the plaintext unchanged.
func (e *NoOpTokenEncryption) Encrypt(plaintext string) (string, error) {
	return plaintext, nil
}

// Decrypt returns the ciphertext unchanged.
func (e *NoOpTokenEncryption) Decrypt(ciphertext string) (string, error) {
	return ciphertext, nil
}
