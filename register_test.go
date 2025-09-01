package oauth

import (
	"errors"
	"testing"
)

func TestRegisterProviderCreator(t *testing.T) {
	// Clean up any existing registrations
	originalRegistry := make(map[string]ProviderCreator)
	providerRegistryMu.Lock()
	for k, v := range providerRegistry {
		originalRegistry[k] = v
	}
	// Clear for clean test
	providerRegistry = make(map[string]ProviderCreator)
	providerRegistryMu.Unlock()

	// Restore original registry after test
	defer func() {
		providerRegistryMu.Lock()
		providerRegistry = originalRegistry
		providerRegistryMu.Unlock()
	}()

	// Test registering a new provider creator
	creator := func(config ProviderConfig) Provider {
		return &mockProvider{name: "test-provider"}
	}

	RegisterProviderCreator("test", creator)

	// Verify it was registered
	types := RegisteredProviderTypes()
	found := false
	for _, t := range types {
		if t == "test" {
			found = true
			break
		}
	}

	if !found {
		t.Error("Provider creator should be registered")
	}

	// Test that duplicate registration is ignored (first one wins)
	anotherCreator := func(config ProviderConfig) Provider {
		return &mockProvider{name: "another-provider"}
	}

	RegisterProviderCreator("test", anotherCreator)

	// The original creator should still be there
	providerRegistryMu.RLock()
	registeredCreator := providerRegistry["test"]
	providerRegistryMu.RUnlock()

	if registeredCreator == nil {
		t.Fatal("Provider creator should still be registered")
	}

	// Create a provider to verify it's the original creator
	provider := registeredCreator(ProviderConfig{})
	if provider.Name() != "test-provider" {
		t.Errorf("Provider name = %s, want %s (original creator should be preserved)", provider.Name(), "test-provider")
	}

	// Test registering with empty name (should be ignored)
	RegisterProviderCreator("", creator)
	RegisterProviderCreator("   ", creator) // whitespace only

	types = RegisteredProviderTypes()
	for _, typ := range types {
		if typ == "" || typ == "   " {
			t.Error("Empty or whitespace-only provider names should be ignored")
		}
	}

	// Test unregistering by passing nil creator
	RegisterProviderCreator("test", nil)

	types = RegisteredProviderTypes()
	for _, typ := range types {
		if typ == "test" {
			t.Error("Provider should be unregistered when nil creator is passed")
		}
	}
}

func TestRegisteredProviderTypes(t *testing.T) {
	// Clean up any existing registrations
	originalRegistry := make(map[string]ProviderCreator)
	providerRegistryMu.Lock()
	for k, v := range providerRegistry {
		originalRegistry[k] = v
	}
	// Clear for clean test
	providerRegistry = make(map[string]ProviderCreator)
	providerRegistryMu.Unlock()

	// Restore original registry after test
	defer func() {
		providerRegistryMu.Lock()
		providerRegistry = originalRegistry
		providerRegistryMu.Unlock()
	}()

	// Initially should be empty
	types := RegisteredProviderTypes()
	if len(types) != 0 {
		t.Errorf("Initial registered types should be empty, got %d", len(types))
	}

	// Register some providers
	creator1 := func(config ProviderConfig) Provider { return &mockProvider{name: "provider1"} }
	creator2 := func(config ProviderConfig) Provider { return &mockProvider{name: "provider2"} }
	creator3 := func(config ProviderConfig) Provider { return &mockProvider{name: "provider3"} }

	RegisterProviderCreator("github", creator1)
	RegisterProviderCreator("google", creator2)
	RegisterProviderCreator("facebook", creator3)

	types = RegisteredProviderTypes()
	if len(types) != 3 {
		t.Errorf("Should have 3 registered types, got %d", len(types))
	}

	expectedTypes := []string{"github", "google", "facebook"}
	for _, expected := range expectedTypes {
		found := false
		for _, actual := range types {
			if actual == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Expected type %s not found in registered types", expected)
		}
	}
}

func TestAutoRegisterBuiltinProviders(t *testing.T) {
	// Clean up any existing registrations
	originalRegistry := make(map[string]ProviderCreator)
	providerRegistryMu.Lock()
	for k, v := range providerRegistry {
		originalRegistry[k] = v
	}
	// Clear for clean test
	providerRegistry = make(map[string]ProviderCreator)
	providerRegistryMu.Unlock()

	// Restore original registry after test
	defer func() {
		providerRegistryMu.Lock()
		providerRegistry = originalRegistry
		providerRegistryMu.Unlock()
	}()

	// Register a mock creator for testing
	RegisterProviderCreator("mock", func(config ProviderConfig) Provider {
		return &mockProvider{name: "mock-auto-registered"}
	})

	// Test auto-registration with explicit type
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"mock-alias": {
				Type:         "mock",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService() should succeed with registered provider: %v", err)
	}
	defer service.Close()

	// Verify provider was auto-registered
	providers := service.GetProviders()
	found := false
	for _, name := range providers {
		if name == "mock-alias" {
			found = true
			break
		}
	}

	if !found {
		t.Error("Provider should be auto-registered")
	}

	// Test auto-registration with alias as type (fallback)
	config2 := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"mock": {
				// No explicit Type, should use alias "mock" as type
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	service2, err := NewService(config2)
	if err != nil {
		t.Fatalf("NewService() should succeed with alias as type: %v", err)
	}
	defer service2.Close()

	providers2 := service2.GetProviders()
	found2 := false
	for _, name := range providers2 {
		if name == "mock" {
			found2 = true
			break
		}
	}

	if !found2 {
		t.Error("Provider should be auto-registered using alias as type")
	}

	// Test failed auto-registration (provider type not found)
	config3 := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"nonexistent": {
				Type:         "nonexistent",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	service3, err := NewService(config3)
	if err == nil {
		service3.Close()
		t.Error("NewService() should fail when provider type is not registered")
	}

	// Test with nil providers (should not cause auto-registration)
	config4 := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers:    nil,
	}

	service4, err := NewService(config4)
	if err != nil {
		t.Fatalf("NewService() should succeed with nil providers: %v", err)
	}
	defer service4.Close()

	unregistered := service4.GetUnregisteredProviders()
	if len(unregistered) != 0 {
		t.Errorf("Should have no unregistered providers, got %d", len(unregistered))
	}
}

func TestAutoRegisterBuiltinProvidersWithFailedRegistration(t *testing.T) {
	// Clean up any existing registrations
	originalRegistry := make(map[string]ProviderCreator)
	providerRegistryMu.Lock()
	for k, v := range providerRegistry {
		originalRegistry[k] = v
	}
	// Clear for clean test
	providerRegistry = make(map[string]ProviderCreator)
	providerRegistryMu.Unlock()

	// Restore original registry after test
	defer func() {
		providerRegistryMu.Lock()
		providerRegistry = originalRegistry
		providerRegistryMu.Unlock()
	}()

	// Register a creator that returns nil (simulates failed provider creation)
	RegisterProviderCreator("failing", func(config ProviderConfig) Provider {
		return nil // Simulate creation failure
	})

	// Test auto-registration with failing creator
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"failing-provider": {
				Type:         "failing",
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	service, err := NewService(config)
	if err == nil {
		service.Close()
		t.Error("NewService() should fail when provider creator returns nil")
	}

	// The error should indicate no providers were registered
	if !errors.Is(err, ErrNoProvidersRegistered) {
		t.Errorf("Expected ErrNoProvidersRegistered, got %v", err)
	}
}

func TestRegisterProviderCreatorConcurrentAccess(t *testing.T) {
	// This test ensures concurrent access to provider registry is safe
	done := make(chan bool, 10)

	// Launch multiple goroutines that register and query providers
	for i := 0; i < 10; i++ {
		go func(id int) {
			defer func() { done <- true }()

			// Register a provider
			creator := func(config ProviderConfig) Provider {
				return &mockProvider{name: "concurrent-provider"}
			}
			RegisterProviderCreator("concurrent", creator)

			// Query registered types
			_ = RegisteredProviderTypes()

			// Unregister the provider
			RegisterProviderCreator("concurrent", nil)
		}(i)
	}

	// Wait for all goroutines to complete
	for i := 0; i < 10; i++ {
		<-done
	}

	// Test should complete without race conditions or panics
}
