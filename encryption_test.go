package oauth

import (
	"testing"
	"time"

	"golang.org/x/oauth2"
)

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
}

func TestNoOpTokenEncryption(t *testing.T) {
	enc := NewNoOpTokenEncryption()
	plain := "token"
	cipher, _ := enc.Encrypt(plain)
	if cipher != plain {
		t.Fatalf("noop encrypt modified value")
	}
	back, _ := enc.Decrypt(cipher)
	if back != plain {
		t.Fatalf("noop decrypt modified value")
	}
}

func TestUserTokenSensitiveFieldEncryption(t *testing.T) {
	enc := NewAESTokenEncryptionFromString("key-for-user-token-encryption-32")
	expiry := time.Now().Add(time.Hour)
	baseTok := &oauth2.Token{AccessToken: "acc-token", RefreshToken: "ref-token", TokenType: "Bearer", Expiry: expiry}

	user := &User{
		Provider: "github",
		UserID:   "u1",
		Token:    baseTok,
		IDToken:  "id-token-123", // Store ID token separately now
	}

	// Capture originals
	origAccess := user.Token.AccessToken
	origRefresh := user.Token.RefreshToken
	origIDToken := user.IDToken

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

	// Decrypt and verify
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
}
