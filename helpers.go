package oauth

import (
	"fmt"
	"net/url"
	"time"
)

// DefaultConfig returns a default OAuth configuration suitable for development.
// BaseURL must be set according to your application's actual URL.
func DefaultConfig(baseURL string) *Config {
	return &Config{
		BaseURL:          baseURL,
		CallbackPath:     DefaultCallbackPath,
		StateTimeout:     DefaultStateTimeout,
		HTTPTimeout:      DefaultHTTPTimeout,
		Providers:        make(map[string]ProviderConfig),
		EnableEncryption: false,
	}
}

// AddProvider is a convenient method to add a provider configuration.
func (c *Config) AddProvider(name, clientID, clientSecret string, scopes ...string) {
	if c.Providers == nil {
		c.Providers = make(map[string]ProviderConfig)
	}
	c.Providers[name] = ProviderConfig{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
	}
}

// EnableTokenEncryption enables token encryption with the provided key.
func (c *Config) EnableTokenEncryption(key string) {
	c.EnableEncryption = true
	c.EncryptionKey = key
}

// SetHTTPTimeout sets the HTTP request timeout.
func (c *Config) SetHTTPTimeout(timeout time.Duration) {
	c.HTTPTimeout = timeout
}

// ParseCallbackParams is a utility function to parse callback parameters from a URL.
func ParseCallbackParams(callbackURL string) (url.Values, error) {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return nil, fmt.Errorf("invalid callback URL: %w", err)
	}
	return u.Query(), nil
}
