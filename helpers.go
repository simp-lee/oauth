package oauth

import (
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
		Name:         name,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
		// Type will be set by autoRegisterBuiltinProviders if not specified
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
