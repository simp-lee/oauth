package sessionstore

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisStore(t *testing.T) {
	// This test requires a Redis instance
	// Skip if Redis is not available
	ctx := context.Background()
	client := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
	})

	// Test Redis connection
	_, err := client.Ping(ctx).Result()
	if err != nil {
		t.Skipf("Redis not available: %v", err)
	}
	defer client.Close()

	store, err := NewRedis(client, ctx)
	if err != nil {
		t.Fatalf("NewRedis() failed: %v", err)
	}
	defer store.Close()

	// Test basic Set/Get operations
	key := "test-key"
	value := "test-value"
	ttl := 10 * time.Second

	err = store.Set(key, value, ttl)
	if err != nil {
		t.Fatalf("Set() failed: %v", err)
	}

	retrievedValue, exists, err := store.Get(key)
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}

	if !exists {
		t.Error("Get() should return exists=true for existing key")
	}

	if retrievedValue != value {
		t.Errorf("Get() = %s, want %s", retrievedValue, value)
	}

	// Test non-existent key
	_, exists, err = store.Get("non-existent-key")
	if err != nil {
		t.Fatalf("Get() with non-existent key failed: %v", err)
	}

	if exists {
		t.Error("Get() should return exists=false for non-existent key")
	}

	// Test Delete
	err = store.Delete(key)
	if err != nil {
		t.Fatalf("Delete() failed: %v", err)
	}

	_, exists, err = store.Get(key)
	if err != nil {
		t.Fatalf("Get() after delete failed: %v", err)
	}

	if exists {
		t.Error("Get() should return exists=false after delete")
	}

	// Test Delete with non-existent key (should not error)
	err = store.Delete("non-existent-key")
	if err != nil {
		t.Errorf("Delete() with non-existent key should not error: %v", err)
	}
}

func TestRedisStoreWithExpiration(t *testing.T) {
	// This test requires a Redis instance
	ctx := context.Background()
	client := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
	})

	// Test Redis connection
	_, err := client.Ping(ctx).Result()
	if err != nil {
		t.Skipf("Redis not available: %v", err)
	}
	defer client.Close()

	store, err := NewRedis(client, ctx)
	if err != nil {
		t.Fatalf("NewRedis() failed: %v", err)
	}
	defer store.Close()

	// Test expiration
	key := "expire-test-key"
	value := "expire-test-value"
	ttl := 100 * time.Millisecond

	err = store.Set(key, value, ttl)
	if err != nil {
		t.Fatalf("Set() failed: %v", err)
	}

	// Wait for expiration
	time.Sleep(200 * time.Millisecond)

	_, exists, err := store.Get(key)
	if err != nil {
		t.Fatalf("Get() after expiration failed: %v", err)
	}

	if exists {
		t.Error("Get() should return exists=false for expired key")
	}
}

func TestNewRedis(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	ctx := context.Background()

	store, err := NewRedis(client, ctx)
	if err != nil {
		t.Fatalf("NewRedis() failed: %v", err)
	}

	if store == nil {
		t.Error("NewRedis() should return a store")
		return
	}

	// Test functionality instead of direct field access to avoid static analysis warnings
	// If the client and context are properly set, basic operations should work
	// We can't test actual Redis operations here without a running Redis instance,
	// but we can test that the store was constructed without panicking

	// Test that the store implements the Store interface
	var _ Store = store

	// Test Close method (should not panic even if Redis is not available)
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Close() should not panic: %v", r)
		}
	}()
	store.Close()
}

func TestNewRedisWithNilClient(t *testing.T) {
	ctx := context.Background()

	// Test with nil client - should return error
	store, err := NewRedis(nil, ctx)
	if err == nil {
		t.Error("NewRedis() with nil client should return error")
	}
	if store != nil {
		t.Error("NewRedis() with nil client should return nil store")
	}
}
