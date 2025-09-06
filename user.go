package oauth

import (
	"fmt"

	"golang.org/x/oauth2"
)

// SensitiveExtraFields defines the token extra fields that contain sensitive data
// and should be encrypted along with access/refresh tokens.
var SensitiveExtraFields = []string{"openid", "unionid", "user_id", "email"}

// User contains the information common amongst most OAuth2 providers.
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
// This includes access token, refresh token, ID token, and sensitive extra fields.
// This is typically called automatically by CompleteAuth() when encryption is enabled.
//
// Purpose: Encrypts all sensitive tokens and fields in User objects for secure storage/transmission.
// The encryption implementation safely handles already-encrypted tokens by checking for the
// "enc:v1:" prefix to avoid double-encryption.
func (u *User) EncryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil {
		return nil
	}

	// Encrypt OAuth2 token fields if token exists
	if u.Token != nil {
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

		// Encrypt sensitive extra fields in token
		extraMap := make(map[string]any)
		hasExtra := false

		for _, field := range SensitiveExtraFields {
			if value := u.Token.Extra(field); value != nil {
				if str, ok := value.(string); ok && str != "" {
					encrypted, err := encryption.Encrypt(str)
					if err != nil {
						return fmt.Errorf("failed to encrypt extra field %s: %w", field, err)
					}
					extraMap[field] = encrypted
					hasExtra = true
				} else {
					extraMap[field] = value // Non-string values pass through
					hasExtra = true
				}
			}
		}

		if hasExtra {
			u.Token = u.Token.WithExtra(extraMap)
		}
	}

	// Encrypt ID token if present (independent of OAuth2 token)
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
// This includes access token, refresh token, ID token, and sensitive extra fields.
func (u *User) DecryptSensitiveFields(encryption TokenEncryption) error {
	if encryption == nil {
		return nil
	}

	// Decrypt OAuth2 token fields if token exists
	if u.Token != nil {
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

		// Decrypt sensitive extra fields in token
		extraMap := make(map[string]any)
		hasExtra := false

		for _, field := range SensitiveExtraFields {
			if value := u.Token.Extra(field); value != nil {
				if str, ok := value.(string); ok && str != "" {
					decrypted, err := encryption.Decrypt(str)
					if err != nil {
						return fmt.Errorf("failed to decrypt extra field %s: %w", field, err)
					}
					extraMap[field] = decrypted
					hasExtra = true
				} else {
					extraMap[field] = value // Non-string values pass through
					hasExtra = true
				}
			}
		}

		if hasExtra {
			u.Token = u.Token.WithExtra(extraMap)
		}
	}

	// Decrypt ID token if present (independent of OAuth2 token)
	if u.IDToken != "" {
		decrypted, err := encryption.Decrypt(u.IDToken)
		if err != nil {
			return fmt.Errorf("failed to decrypt ID token: %w", err)
		}
		u.IDToken = decrypted
	}

	return nil
}
