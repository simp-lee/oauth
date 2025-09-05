package oauth

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// ValidateConfig validates OAuth service configuration
func ValidateConfig(config *Config) error {
	if config == nil {
		return NewConfigError("config", "cannot be nil")
	}

	// BaseURL can be empty for development/testing scenarios
	// buildCallbackURL will handle localhost fallback
	if config.BaseURL != "" {
		// Validate BaseURL format if provided
		parsedURL, err := url.Parse(config.BaseURL)
		if err != nil {
			return NewConfigError("base_url", fmt.Sprintf("invalid URL format: %v", err))
		}

		// Check that parsed URL has a scheme and host
		if parsedURL.Scheme == "" || parsedURL.Host == "" {
			return NewConfigError("base_url", "must be a valid absolute URL with scheme and host")
		}
	}

	if config.CallbackPath == "" {
		config.CallbackPath = DefaultCallbackPath
	}

	// Validate CallbackPath format
	if !strings.HasPrefix(config.CallbackPath, "/") {
		return NewConfigError("callback_path", "must start with '/'")
	}

	// Check for path traversal patterns
	if strings.Contains(config.CallbackPath, "..") {
		return NewConfigError("callback_path", "cannot contain '..' for security reasons")
	}

	// Ensure it's a clean path
	if cleanPath := strings.TrimSpace(config.CallbackPath); cleanPath != config.CallbackPath {
		return NewConfigError("callback_path", "cannot contain leading or trailing whitespace")
	}

	// Validate providers when provided. It's valid to configure none and
	// register providers programmatically via Service.RegisterProvider.
	for name, providerConfig := range config.Providers {
		if err := validateProviderConfig(name, providerConfig); err != nil {
			return fmt.Errorf("invalid provider '%s': %w", name, err)
		}
	}

	// Validate encryption configuration
	if config.EnableEncryption && config.EncryptionKey == "" {
		return NewConfigError("encryption_key", "is required when encryption is enabled")
	}

	if config.EnableEncryption {
		keyLen := len(config.EncryptionKey)
		if keyLen < 16 {
			return NewConfigError("encryption_key", "must be at least 16 characters long for security")
		}
		if keyLen < 32 {
			// Log a warning but don't fail - we'll hash it to 32 bytes
			// Consider adding a logger interface to the service in the future
		}
	}

	// Set default timeout if not specified
	if config.StateTimeout == 0 {
		config.StateTimeout = DefaultStateTimeout
	}

	// Set default HTTP timeout if not specified and no custom client provided
	if config.HTTPTimeout == 0 && config.HTTPClient == nil {
		config.HTTPTimeout = DefaultHTTPTimeout
	}

	return nil
}

// validateProviderConfig validates a single provider configuration
func validateProviderConfig(name string, config ProviderConfig) error {
	if name == "" {
		return NewConfigError("name", "provider name is required")
	}

	if config.ClientID == "" {
		return NewConfigError("client_id", "is required")
	}

	// Validate provider type if specified (otherwise falls back to name for backward compatibility)
	if config.Type != "" {
		validTypes := []string{"google", "github", "generic-oidc", "oidc"}
		isValid := slices.Contains(validTypes, strings.ToLower(config.Type))
		if !isValid {
			return NewConfigError("type", fmt.Sprintf("must be one of: %s", strings.Join(validTypes, ", ")))
		}
	}

	// ClientSecret is optional for PKCE flows (public clients like SPAs)
	// Leave validation to the provider

	// Validate custom URLs if provided
	if config.AuthURL != "" {
		if err := validateURL(config.AuthURL); err != nil {
			return NewConfigError("auth_url", err.Error())
		}
	}

	if config.TokenURL != "" {
		if err := validateURL(config.TokenURL); err != nil {
			return NewConfigError("token_url", err.Error())
		}
	}

	if config.UserInfoURL != "" {
		if err := validateURL(config.UserInfoURL); err != nil {
			return NewConfigError("user_info_url", err.Error())
		}
	}

	// Validate IssuerURL for OIDC providers
	if config.IssuerURL != "" {
		if err := validateURL(config.IssuerURL); err != nil {
			return NewConfigError("issuer_url", err.Error())
		}
	}

	// Validate relationship between Type and IssuerURL
	providerType := strings.ToLower(config.Type)
	if providerType == "" {
		providerType = strings.ToLower(name) // fallback to name
	}

	if (providerType == "generic-oidc" || providerType == "oidc") && config.IssuerURL == "" {
		return NewConfigError("issuer_url", "is required for generic OIDC providers")
	}

	return nil
}

// validateURL validates that a URL string is properly formatted and absolute.
func validateURL(urlStr string) error {
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		return fmt.Errorf("invalid URL format: %v", err)
	}
	if parsedURL.Scheme == "" || parsedURL.Host == "" {
		return errors.New("must be a valid absolute URL")
	}
	return nil
}
