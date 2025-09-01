package oauth

import (
	"context"
	"net/url"
	"strconv"
	"testing"

	"github.com/simp-lee/oauth/sessionstore"
)

func BenchmarkServiceBeginAuth(b *testing.B) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"mock": {
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	service, err := NewService(config)
	if err != nil {
		b.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	ctx := context.Background()

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := service.BeginAuth(ctx, "mock")
			if err != nil {
				b.Errorf("BeginAuth() failed: %v", err)
			}
		}
	})
}

func BenchmarkServiceCompleteAuth(b *testing.B) {
	config := &Config{
		BaseURL:      "http://localhost:8080",
		CallbackPath: "/auth/callback",
		Providers: map[string]ProviderConfig{
			"mock": {
				ClientID:     "test-id",
				ClientSecret: "test-secret",
			},
		},
	}

	service, err := NewService(config)
	if err != nil {
		b.Fatalf("NewService() failed: %v", err)
	}
	defer service.Close()

	// Register mock provider
	mockProvider := &mockProvider{name: "mock"}
	service.RegisterProvider("mock", mockProvider)

	ctx := context.Background()

	// Pre-generate auth URLs to get states
	states := make([]string, b.N)
	for i := 0; i < b.N; i++ {
		_, err := service.BeginAuth(ctx, "mock")
		if err != nil {
			b.Fatalf("BeginAuth() failed: %v", err)
		}
		// Get the state from the last session
		if mockSession, ok := mockProvider.lastSession.(*mockSession); ok {
			states[i] = mockSession.state
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		params := url.Values{}
		params.Set("state", states[i])
		params.Set("code", "test-code-"+strconv.Itoa(i))

		_, err := service.CompleteAuth(ctx, "mock", params)
		if err != nil {
			b.Errorf("CompleteAuth() failed: %v", err)
		}
	}
}

func BenchmarkMemoryStorage(b *testing.B) {
	store := sessionstore.NewMemory()
	defer store.Close()

	b.Run("Set", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			i := 0
			for pb.Next() {
				key := "bench-key-" + strconv.Itoa(i)
				value := "bench-value-" + strconv.Itoa(i)
				store.Set(key, value, DefaultStateTimeout)
				i++
			}
		})
	})

	// Pre-populate for Get benchmark
	for i := 0; i < 10000; i++ {
		store.Set("get-key-"+strconv.Itoa(i), "get-value-"+strconv.Itoa(i), DefaultStateTimeout)
	}

	b.Run("Get", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			i := 0
			for pb.Next() {
				key := "get-key-" + strconv.Itoa(i%10000)
				store.Get(key)
				i++
			}
		})
	})

	b.Run("Delete", func(b *testing.B) {
		// Pre-populate for Delete benchmark
		for i := 0; i < b.N; i++ {
			store.Set("del-key-"+strconv.Itoa(i), "del-value-"+strconv.Itoa(i), DefaultStateTimeout)
		}
		b.ResetTimer()

		for i := 0; i < b.N; i++ {
			key := "del-key-" + strconv.Itoa(i)
			store.Delete(key)
		}
	})
}
