package oauth

import (
	"fmt"
	"strings"
	"sync"
)

// ProviderCreator function type for creating providers
type ProviderCreator func(config ProviderConfig) Provider

// Global registry for OAuth providers
var (
	providerRegistry   = make(map[string]ProviderCreator)
	providerRegistryMu sync.RWMutex
)

// providerImportHints provides human-friendly hints for missing creators
// without importing those packages here (avoiding circular dependencies).
var providerImportHints = map[string]string{
	"wechat": "import _ \"github.com/simp-lee/oauth/providers/wechat\"  // or import _ \"github.com/simp-lee/oauth/providers/all\"",
}

// RegisterProviderCreator registers a provider creator function
func RegisterProviderCreator(name string, creator ProviderCreator) {
	providerRegistryMu.Lock()
	defer providerRegistryMu.Unlock()
	// Empty name is a no-op to avoid polluting registry.
	if strings.TrimSpace(name) == "" {
		return
	}
	if creator == nil {
		delete(providerRegistry, name)
		return
	}
	// Best practice: avoid surprising overrides. Keep the first registration.
	if _, exists := providerRegistry[name]; exists {
		return
	}
	providerRegistry[name] = creator
}

// RegisteredProviderTypes returns the list of known provider type keys in the global registry.
func RegisteredProviderTypes() []string {
	providerRegistryMu.RLock()
	defer providerRegistryMu.RUnlock()
	keys := make([]string, 0, len(providerRegistry))
	for k := range providerRegistry {
		keys = append(keys, k)
	}
	return keys
}

// autoRegisterBuiltinProviders automatically registers built-in providers
func (s *Service) autoRegisterBuiltinProviders() {
	if s.config == nil || s.config.Providers == nil {
		return
	}

	for alias, cfg := range s.config.Providers {
		// Prefer explicit type; fallback to alias as type
		typ := cfg.Type
		if typ == "" {
			typ = alias
		}

		providerRegistryMu.RLock()
		creator, exists := providerRegistry[typ]
		providerRegistryMu.RUnlock()

		if exists {
			if provider := creator(cfg); provider != nil {
				// Reuse the public RegisterProvider to set callback URL and lock correctly
				if err := s.RegisterProvider(alias, provider); err != nil {
					s.mu.Lock()
					s.unregisteredProviders = append(s.unregisteredProviders,
						fmt.Sprintf("%s (type: %s) - registration failed: %v", alias, typ, err))
					s.mu.Unlock()
				}
			} else {
				// Creator returned nil, treat as failure
				s.mu.Lock()
				s.unregisteredProviders = append(s.unregisteredProviders,
					fmt.Sprintf("%s (type: %s) - creator returned nil", alias, typ))
				s.mu.Unlock()
			}
		} else {
			// Track missing creators for diagnostics
			s.mu.Lock()
			if hint, ok := providerImportHints[typ]; ok {
				s.unregisteredProviders = append(s.unregisteredProviders,
					fmt.Sprintf("%s (type: %s) - missing registration: please add to your app: %s", alias, typ, hint))
			} else {
				s.unregisteredProviders = append(s.unregisteredProviders, fmt.Sprintf("%s (type: %s)", alias, typ))
			}
			s.mu.Unlock()
		}
	}
}
