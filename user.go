package oauth

import (
	"fmt"
	"time"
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

	// OAuth tokens
	AccessToken  string     `json:"access_token"`
	RefreshToken string     `json:"refresh_token,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`

	// All the "raw" data from the provider can be found in the `RawData` field.
	RawData map[string]any `json:"raw_data,omitempty"`
}

// IsTokenExpired checks if the user's access token is expired.
func (u *User) IsTokenExpired() bool {
	if u.ExpiresAt == nil {
		return false // No expiration time set
	}
	return time.Now().After(*u.ExpiresAt)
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
func (u *User) EncryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil {
		return nil // No encryption provided
	}

	// Encrypt access token
	if u.AccessToken != "" {
		encrypted, err := encryption.Encrypt(u.AccessToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt access token: %w", err)
		}
		u.AccessToken = encrypted
	}

	// Encrypt refresh token
	if u.RefreshToken != "" {
		encrypted, err := encryption.Encrypt(u.RefreshToken)
		if err != nil {
			return fmt.Errorf("failed to encrypt refresh token: %w", err)
		}
		u.RefreshToken = encrypted
	}

	return nil
}

// DecryptSensitiveFields decrypts the sensitive user fields using the provided encryption.
func (u *User) DecryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil {
		return nil // No encryption provided
	}

	// Decrypt access token
	if u.AccessToken != "" {
		decrypted, err := encryption.Decrypt(u.AccessToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt access token: %w", err)
		}
		u.AccessToken = decrypted
	}

	// Decrypt refresh token
	if u.RefreshToken != "" {
		decrypted, err := encryption.Decrypt(u.RefreshToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt refresh token: %w", err)
		}
		u.RefreshToken = decrypted
	}

	return nil
}
