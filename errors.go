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
	ErrProviderMismatch = errors.New("oauth: provider mismatch")
	ErrSessionNotFound  = errors.New("oauth: session not found or expired")
	ErrInvalidToken     = errors.New("oauth: invalid or expired token")
	ErrMissingCode      = errors.New("oauth: missing authorization code")
	// ErrNoProvidersRegistered is returned when no configured providers could be
	// auto-registered (commonly due to missing blank imports like
	// _ "github.com/simp-lee/oauth/providers/all").
	ErrNoProvidersRegistered = errors.New("oauth: no providers registered from config")
	// ErrDuplicateProviderName indicates RegisterProvider called with an alias
	// that is already in use. This avoids surprising silent overrides.
	ErrDuplicateProviderName = errors.New("oauth: duplicate provider name")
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

// ProviderError represents a provider-specific error.
type ProviderError struct {
	Provider string
	Code     string
	Message  string
}

func (e *ProviderError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("provider '%s' error [%s]: %s", e.Provider, e.Code, e.Message)
	}
	return fmt.Sprintf("provider '%s' error: %s", e.Provider, e.Message)
}

// NewProviderError creates a new provider error.
func NewProviderError(provider, code, message string) *ProviderError {
	return &ProviderError{Provider: provider, Code: code, Message: message}
}
