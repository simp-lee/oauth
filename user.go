package oauth

import (
	"fmt"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// User contains the information common amongst most OAuth2 providers.
// Inspired by goth.User but tailored for modern applications.
type User struct {
	// Provider information
	Provider string `json:"provider"`
	UserID   string `json:"user_id"` // Provider's user ID
	Email    string `json:"email,omitempty"`

	// User profile
	Name      string `json:"name,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	NickName  string `json:"nickname,omitempty"`
	AvatarURL string `json:"avatar_url,omitempty"`
	Location  string `json:"location,omitempty"`

	// OAuth2 token information
	Token *oauth2.Token `json:"token"`

	// OIDC-specific information (if available)
	IDToken     string         `json:"id_token,omitempty"`
	IDClaims    oidc.IDToken   `json:"-"` // Not serialized, use IDClaimsRaw for JSON
	IDClaimsRaw map[string]any `json:"id_claims,omitempty"`

	// All the "raw" data from the provider can be found in the `RawData` field.
	RawData map[string]any `json:"raw_data,omitempty"`
}

// IsTokenExpired checks if the user's access token is expired.
func (u *User) IsTokenExpired() bool {
	if u.Token == nil {
		return true
	}
	return !u.Token.Valid()
}

// GetDisplayName returns the best available display name for the user.
func (u *User) GetDisplayName() string {
	if u.Name != "" {
		return u.Name
	}
	if u.NickName != "" {
		return u.NickName
	}
	if u.FirstName != "" && u.LastName != "" {
		return u.FirstName + " " + u.LastName
	}
	if u.FirstName != "" {
		return u.FirstName
	}
	if u.Email != "" {
		return u.Email
	}
	return u.UserID
}

// EncryptSensitiveFields encrypts the sensitive user fields using the provided encryption.
// Only encrypts AccessToken and RefreshToken to avoid potential data loss with Token.Extra fields.
// ID Token should be stored in User.IDToken field and encrypted there if needed.
func (u *User) EncryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil || u.Token == nil {
		return nil // No encryption provided or no token
	}

	// Encrypt access token
	if u.Token.AccessToken != "" {
		encrypted, err := encryption.Encrypt(u.Token.AccessToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt access token: %w", err)
		}
		u.Token.AccessToken = encrypted
	}

	// Encrypt refresh token
	if u.Token.RefreshToken != "" {
		encrypted, err := encryption.Encrypt(u.Token.RefreshToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt refresh token: %w", err)
		}
		u.Token.RefreshToken = encrypted
	}

	// Encrypt ID token if present
	if u.IDToken != "" {
		encrypted, err := encryption.Encrypt(u.IDToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt ID token: %w", err)
		}
		u.IDToken = encrypted
	}

	return nil
}

// DecryptSensitiveFields decrypts the sensitive user fields using the provided encryption.
// Only decrypts AccessToken and RefreshToken to avoid potential data loss with Token.Extra fields.
func (u *User) DecryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil || u.Token == nil {
		return nil // No encryption provided or no token
	}

	// Decrypt access token
	if u.Token.AccessToken != "" {
		decrypted, err := encryption.Decrypt(u.Token.AccessToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt access token: %w", err)
		}
		u.Token.AccessToken = decrypted
	}

	// Decrypt refresh token
	if u.Token.RefreshToken != "" {
		decrypted, err := encryption.Decrypt(u.Token.RefreshToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt refresh token: %w", err)
		}
		u.Token.RefreshToken = decrypted
	}

	// Decrypt ID token if present
	if u.IDToken != "" {
		decrypted, err := encryption.Decrypt(u.IDToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt ID token: %w", err)
		}
		u.IDToken = decrypted
	}

	return nil
}
