package oauth

import (
	"fmt"
	"net/url"
	"reflect"
	"sync"
	"unsafe"

	"golang.org/x/oauth2"
)

// DefaultSensitiveExtraFields defines the default token extra fields that contain sensitive data
// and should be encrypted along with access/refresh tokens.
var DefaultSensitiveExtraFields = []string{"openid", "unionid", "user_id", "email"}

// Global configuration for sensitive fields with thread-safe access
var (
	currentSensitiveFields []string
	sensitiveFieldsMu      sync.RWMutex
)

func init() {
	// Initialize with default sensitive fields
	currentSensitiveFields = make([]string, len(DefaultSensitiveExtraFields))
	copy(currentSensitiveFields, DefaultSensitiveExtraFields)
}

// SetSensitiveExtraFields configures which token extra fields should be considered sensitive
// and encrypted. This allows customization based on security requirements and use cases.
//
// Example usage:
//
//	oauth.SetSensitiveExtraFields([]string{"openid", "unionid"}) // Only OAuth IDs
//	oauth.SetSensitiveExtraFields([]string{"openid", "unionid", "session_key", "phone"}) // Extended set
//	oauth.SetSensitiveExtraFields([]string{}) // No extra field encryption
//
// Note: Access tokens, refresh tokens, and ID tokens are always encrypted regardless of this setting.
func SetSensitiveExtraFields(fields []string) {
	sensitiveFieldsMu.Lock()
	defer sensitiveFieldsMu.Unlock()

	currentSensitiveFields = make([]string, len(fields))
	copy(currentSensitiveFields, fields)
}

// GetSensitiveExtraFields returns the current list of sensitive extra fields.
func GetSensitiveExtraFields() []string {
	sensitiveFieldsMu.RLock()
	defer sensitiveFieldsMu.RUnlock()

	result := make([]string, len(currentSensitiveFields))
	copy(result, currentSensitiveFields)
	return result
}

// getSensitiveFieldsForEncryption returns a copy of current sensitive fields for encryption use
func getSensitiveFieldsForEncryption() []string {
	return GetSensitiveExtraFields()
}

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
	return u.encryptSensitiveFields(encryption, nil)
}

// encryptSensitiveFields provides internal access with error handler support.
// Used by oauth service to pass the configured error handler.
func (u *User) encryptSensitiveFields(encryption TokenEncryption, errorHandler func(error)) error {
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
		if err := u.encryptTokenExtraFields(encryption, errorHandler); err != nil {
			return err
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
// Uses strict validation - requires all tokens to be properly encrypted for data integrity.
func (u *User) DecryptSensitiveFields(encryption TokenEncryption) error {
	return u.decryptSensitiveFields(encryption, nil)
}

// decryptSensitiveFields provides internal access with error handler support.
// Used by oauth service to pass the configured error handler.
func (u *User) decryptSensitiveFields(encryption TokenEncryption, errorHandler func(error)) error {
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
		if err := u.decryptTokenExtraFields(encryption, errorHandler); err != nil {
			return err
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

// encryptTokenExtraFields encrypts sensitive extra fields in the OAuth2 token
// while preserving all non-sensitive fields to avoid field truncation.
//
// This method addresses the issue where oauth2.Token.WithExtra() completely replaces
// the internal raw map, potentially losing other important extra fields such as
// scope, token_type, expires_in, and provider-specific fields.
//
// The solution uses reflection to safely access all existing extra fields from
// the token's private 'raw' field, then creates a new map that preserves all
// existing fields while only encrypting the ones listed in SensitiveExtraFields.
func (u *User) encryptTokenExtraFields(encryption TokenEncryption, errorHandler func(error)) error {
	if u.Token == nil {
		return nil
	}

	// Get all current extra fields using reflection
	allExtraFields, err := u.getAllTokenExtraFields()
	if err != nil {
		if errorHandler != nil {
			errorHandler(fmt.Errorf("token extra field reflection failed (oauth2 library compatibility issue): %w", err))
			return nil // Continue without extra field encryption
		}
		return fmt.Errorf("failed to access token extra fields: %w", err)
	}
	if allExtraFields == nil {
		return nil
	}

	// Create a new map with all existing fields
	newExtraMap := make(map[string]any)

	// Copy all existing fields first
	for key, value := range allExtraFields {
		newExtraMap[key] = value
	}

	// Encrypt only the sensitive fields
	sensitiveFields := getSensitiveFieldsForEncryption()
	for _, field := range sensitiveFields {
		if value, exists := newExtraMap[field]; exists {
			if str, ok := value.(string); ok && str != "" {
				encrypted, err := encryption.Encrypt(str)
				if err != nil {
					return fmt.Errorf("failed to encrypt extra field %s: %w", field, err)
				}
				newExtraMap[field] = encrypted
			}
			// Non-string values are preserved as-is
		}
	}

	// Replace the token with updated extra fields
	u.Token = u.Token.WithExtra(newExtraMap)
	return nil
}

// decryptTokenExtraFields decrypts sensitive extra fields in the OAuth2 token
// while preserving all non-sensitive fields to avoid field truncation.
//
// This method mirrors encryptTokenExtraFields but performs decryption instead.
// It ensures that non-sensitive extra fields like scope, expires_in, etc. are
// not lost during the decryption process.
func (u *User) decryptTokenExtraFields(encryption TokenEncryption, errorHandler func(error)) error {
	if u.Token == nil {
		return nil
	}

	// Get all current extra fields using reflection
	allExtraFields, err := u.getAllTokenExtraFields()
	if err != nil {
		if errorHandler != nil {
			errorHandler(fmt.Errorf("token extra field reflection failed (oauth2 library compatibility issue): %w", err))
			return nil // Continue without extra field decryption
		}
		return fmt.Errorf("failed to access token extra fields: %w", err)
	}
	if allExtraFields == nil {
		return nil
	}

	// Create a new map with all existing fields
	newExtraMap := make(map[string]any)

	// Copy all existing fields first
	for key, value := range allExtraFields {
		newExtraMap[key] = value
	}

	// Decrypt only the sensitive fields
	sensitiveFields := getSensitiveFieldsForEncryption()
	for _, field := range sensitiveFields {
		if value, exists := newExtraMap[field]; exists {
			if str, ok := value.(string); ok && str != "" {
				decrypted, err := encryption.Decrypt(str)
				if err != nil {
					return fmt.Errorf("failed to decrypt extra field %s: %w", field, err)
				}
				newExtraMap[field] = decrypted
			}
			// Non-string values are preserved as-is
		}
	}

	// Replace the token with updated extra fields
	u.Token = u.Token.WithExtra(newExtraMap)
	return nil
}

// getAllTokenExtraFields safely extracts all extra fields from the OAuth2 token
// using reflection to access the private 'raw' field. This method handles both
// map[string]any and url.Values types that oauth2.Token uses internally.
//
// Background: The golang.org/x/oauth2.Token struct stores extra fields in a private
// 'raw' field that can be either map[string]any (when the token comes from JSON)
// or url.Values (when the token comes from form-encoded responses). The public
// Extra() method only returns individual values, and WithExtra() completely replaces
// the internal map, which can cause loss of non-targeted fields.
//
// This method uses unsafe reflection to access the private field safely and
// handles both storage formats by converting them to a unified map[string]any
// representation. This allows us to preserve all existing extra fields while
// selectively encrypting/decrypting only the sensitive ones.
//
// Security note: While this uses unsafe reflection, it's the only reliable way
// to preserve all extra fields without losing data. The alternative would be
// to maintain a separate mapping of all possible extra field names, which is
// not practical given that different OAuth providers can add arbitrary fields.
//
// Returns:
//   - map[string]any: All extra fields from the token, or nil if no fields exist
//   - error: Non-nil if reflection fails or token structure is incompatible
func (u *User) getAllTokenExtraFields() (map[string]any, error) {
	if u.Token == nil {
		return nil, nil
	}

	// Use reflection to access the private 'raw' field
	tokenValue := reflect.ValueOf(u.Token).Elem()
	rawField := tokenValue.FieldByName("raw")

	if !rawField.IsValid() {
		return nil, fmt.Errorf("oauth2.Token 'raw' field not found - possible library version mismatch")
	}

	if rawField.IsNil() {
		return nil, nil
	}

	// Convert the raw field to interface{} using unsafe pointer
	rawInterface := reflect.NewAt(rawField.Type(), unsafe.Pointer(rawField.UnsafeAddr())).Elem().Interface()

	// Handle both map[string]any and url.Values cases
	switch raw := rawInterface.(type) {
	case map[string]any:
		// Direct map case - clone it
		result := make(map[string]any, len(raw))
		for k, v := range raw {
			result[k] = v
		}
		return result, nil

	case url.Values:
		// url.Values case - convert to map[string]any
		result := make(map[string]any, len(raw))
		for k, values := range raw {
			if len(values) == 1 {
				result[k] = values[0]
			} else if len(values) > 1 {
				result[k] = values
			}
		}
		return result, nil

	default:
		// Unknown type - this might indicate a library version change
		return nil, fmt.Errorf("oauth2.Token 'raw' field has unexpected type %T - expected map[string]any or url.Values", raw)
	}
}
