package oauth

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/simp-lee/oauth/sessionstore"
)

// Benchmark OAuth service operations

func BenchmarkServiceBeginAuth(b *testing.B) {
	t := &testing.T{}
	service := newTestService(t)
	mockProvider := newMockProvider("bench")
	service.RegisterProvider(mockProvider)

	ctx := context.Background()

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := service.BeginAuth(ctx, "bench")
		if err != nil {
			b.Fatalf("BeginAuth failed: %v", err)
		}
	}
}

func BenchmarkServiceCompleteAuth(b *testing.B) {
	t := &testing.T{}
	service := newTestService(t)
	mockProvider := newMockProvider("bench")
	service.RegisterProvider(mockProvider)

	ctx := context.Background()

	// Pre-generate auth URLs and states
	states := make([]string, b.N)
	for i := 0; i < b.N; i++ {
		authURL, err := service.BeginAuth(ctx, "bench")
		if err != nil {
			b.Fatalf("BeginAuth failed: %v", err)
		}

		// Extract state from auth URL
		parsedURL, _ := url.Parse(authURL)
		states[i] = parsedURL.Query().Get("state")
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		params := url.Values{}
		params.Set("code", "test-code")
		params.Set("state", states[i])

		_, err := service.CompleteAuth(ctx, params)
		if err != nil {
			b.Fatalf("CompleteAuth failed: %v", err)
		}
	}
}

func BenchmarkProviderFetchUser(b *testing.B) {
	provider := newMockProvider("bench")
	ctx := context.Background()
	token := createTestToken(nil)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := provider.FetchUser(ctx, token)
		if err != nil {
			b.Fatalf("FetchUser failed: %v", err)
		}
	}
}

// Benchmark encryption operations

func BenchmarkTokenEncryption(b *testing.B) {
	enc := &mockEncryption{}
	token := "test-access-token-1234567890"

	b.Run("Encrypt", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, err := enc.Encrypt(token)
			if err != nil {
				b.Fatalf("Encrypt failed: %v", err)
			}
		}
	})

	// Pre-encrypt for decryption benchmark
	encrypted, _ := enc.Encrypt(token)

	b.Run("Decrypt", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, err := enc.Decrypt(encrypted)
			if err != nil {
				b.Fatalf("Decrypt failed: %v", err)
			}
		}
	})
}

func BenchmarkUserSensitiveFieldsEncryption(b *testing.B) {
	enc := &mockEncryption{}

	b.Run("EncryptSensitiveFields", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			user := createTestUser("bench", "user123", map[string]interface{}{
				"custom_field": "sensitive-data",
				"api_key":      "api-key-value",
			})

			err := user.EncryptSensitiveFields(enc)
			if err != nil {
				b.Fatalf("EncryptSensitiveFields failed: %v", err)
			}
		}
	})

	b.Run("DecryptSensitiveFields", func(b *testing.B) {
		// Pre-encrypt users for decryption benchmark
		users := make([]*User, b.N)
		for i := 0; i < b.N; i++ {
			user := createTestUser("bench", "user123", map[string]interface{}{
				"custom_field": "sensitive-data",
				"api_key":      "api-key-value",
			})
			user.EncryptSensitiveFields(enc)
			users[i] = user
		}

		b.ResetTimer()
		b.ReportAllocs()

		for i := 0; i < b.N; i++ {
			err := users[i].DecryptSensitiveFields(enc)
			if err != nil {
				b.Fatalf("DecryptSensitiveFields failed: %v", err)
			}
		}
	})
}

// Benchmark AES encryption specifically

func BenchmarkAESEncryption(b *testing.B) {
	enc := NewAESTokenEncryptionFromString("benchmark-key-for-testing-32ch")

	testCases := []struct {
		name string
		data string
	}{
		{"Short", "short-token"},
		{"Medium", "medium-length-access-token-1234567890"},
		{"Long", fmt.Sprintf("very-long-token-%s", strings.Repeat("x", 1000))},
	}

	for _, tc := range testCases {
		b.Run(fmt.Sprintf("Encrypt_%s", tc.name), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_, err := enc.Encrypt(tc.data)
				if err != nil {
					b.Fatalf("Encrypt failed: %v", err)
				}
			}
		})

		// Pre-encrypt for decryption benchmark
		encrypted, _ := enc.Encrypt(tc.data)

		b.Run(fmt.Sprintf("Decrypt_%s", tc.name), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_, err := enc.Decrypt(encrypted)
				if err != nil {
					b.Fatalf("Decrypt failed: %v", err)
				}
			}
		})
	}
}

// Benchmark session store operations

func BenchmarkSessionStore(b *testing.B) {
	store := sessionstore.NewMemory()

	b.Run("Set", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			key := fmt.Sprintf("key-%d", i)
			value := fmt.Sprintf("value-%d", i)
			store.Set(key, value, time.Minute)
		}
	})

	// Pre-populate for Get benchmark
	for i := 0; i < b.N; i++ {
		key := fmt.Sprintf("key-%d", i)
		value := fmt.Sprintf("value-%d", i)
		store.Set(key, value, time.Minute)
	}

	b.Run("Get", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			key := fmt.Sprintf("key-%d", i%b.N)
			_, _, _ = store.Get(key)
		}
	})

	b.Run("Delete", func(b *testing.B) {
		// Pre-populate for Delete benchmark
		for i := 0; i < b.N; i++ {
			key := fmt.Sprintf("del-key-%d", i)
			value := fmt.Sprintf("del-value-%d", i)
			store.Set(key, value, time.Minute)
		}

		b.ResetTimer()
		b.ReportAllocs()

		for i := 0; i < b.N; i++ {
			key := fmt.Sprintf("del-key-%d", i)
			store.Delete(key)
		}
	})
}

// Benchmark concurrent operations

func BenchmarkConcurrentOperations(b *testing.B) {
	t := &testing.T{}
	service := newTestService(t)
	mockProvider := newMockProvider("concurrent")
	service.RegisterProvider(mockProvider)

	b.Run("ConcurrentBeginAuth", func(b *testing.B) {
		ctx := context.Background()

		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, err := service.BeginAuth(ctx, "concurrent")
				if err != nil {
					b.Fatalf("BeginAuth failed: %v", err)
				}
			}
		})
	})

	b.Run("ConcurrentEncryption", func(b *testing.B) {
		enc := &mockEncryption{}
		token := "concurrent-test-token"

		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				encrypted, err := enc.Encrypt(token)
				if err != nil {
					b.Fatalf("Encrypt failed: %v", err)
				}

				_, err = enc.Decrypt(encrypted)
				if err != nil {
					b.Fatalf("Decrypt failed: %v", err)
				}
			}
		})
	})
}

// Benchmark memory usage

func BenchmarkMemoryUsage(b *testing.B) {
	b.Run("CreateService", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			t := &testing.T{}
			service := newTestService(t)
			_ = service
		}
	})

	b.Run("CreateUser", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			user := createTestUser("bench", fmt.Sprintf("user-%d", i), nil)
			_ = user
		}
	})

	b.Run("CreateToken", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			token := createTestToken(map[string]interface{}{
				"custom_field": fmt.Sprintf("value-%d", i),
			})
			_ = token
		}
	})
}

// Benchmark provider operations

func BenchmarkProviderOperations(b *testing.B) {
	provider := newMockProvider("bench")
	ctx := context.Background()

	b.Run("AuthCodeURL", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			state := fmt.Sprintf("state-%d", i)
			_ = provider.AuthCodeURL(state)
		}
	})

	b.Run("TokenSource", func(b *testing.B) {
		token := createTestToken(nil)

		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = provider.TokenSource(ctx, token)
		}
	})
}

// Benchmark edge cases

func BenchmarkEdgeCases(b *testing.B) {
	enc := &mockEncryption{}

	b.Run("EmptyStringEncryption", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			encrypted, err := enc.Encrypt("")
			if err != nil {
				b.Fatalf("Encrypt failed: %v", err)
			}

			_, err = enc.Decrypt(encrypted)
			if err != nil {
				b.Fatalf("Decrypt failed: %v", err)
			}
		}
	})

	b.Run("LargeTokenData", func(b *testing.B) {
		largeToken := strings.Repeat("x", 10000) // 10KB token

		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			encrypted, err := enc.Encrypt(largeToken)
			if err != nil {
				b.Fatalf("Encrypt failed: %v", err)
			}

			_, err = enc.Decrypt(encrypted)
			if err != nil {
				b.Fatalf("Decrypt failed: %v", err)
			}
		}
	})
}

// Benchmark state generation

func BenchmarkStateGeneration(b *testing.B) {
	b.Run("GenerateRandomState", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = generateRandomState()
		}
	})
}
