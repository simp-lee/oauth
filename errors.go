package oauth

import (
	"errors"
	"fmt"
)

// Well-known errors to allow callers to use errors.Is for branching.
var (
	ErrProviderNotFound = errors.New("oauth: provider not found")
	ErrMissingState     = errors.New("oauth: missing state parameter")
	ErrInvalidState     = errors.New("oauth: invalid or expired state")
	ErrInvalidToken     = errors.New("oauth: invalid or expired token")
	ErrMissingCode      = errors.New("oauth: missing authorization code")
	ErrOIDCNotSupported = errors.New("oauth: OIDC not supported by this provider")
	ErrNoRefreshToken   = errors.New("oauth: no refresh token available")
	// ErrDuplicateProviderName indicates RegisterProvider called with an alias
	// that is already in use. This avoids surprising silent overrides.
	ErrDuplicateProviderName = errors.New("oauth: duplicate provider name")
	// ErrServiceClosed indicates that the service has been closed and cannot be used
	ErrServiceClosed = errors.New("oauth: service has been closed")
)

// ConfigError represents a configuration validation error.
type ConfigError struct {
	Field   string
	Message string
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("config error in field '%s': %s", e.Field, e.Message)
}

// NewConfigError creates a new configuration error.
func NewConfigError(field, message string) *ConfigError {
	return &ConfigError{Field: field, Message: message}
}
