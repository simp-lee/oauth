package sessionstore

import (
	"fmt"
	"testing"
	"time"
)

func TestMemoryStore(t *testing.T) {
	store := NewMemory()
	defer store.Close()

	testStoreBasic(t, store)
	testStoreTTL(t, store)
	testStoreConcurrency(t, store)
}

func testStoreBasic(t *testing.T, store Store) {
	// Test Set and Get
	err := store.Set("key1", "value1", time.Hour)
	if err != nil {
		t.Fatalf("Set() failed: %v", err)
	}

	value, exists, err := store.Get("key1")
	if err != nil {
		t.Fatalf("Get() failed: %v", err)
	}
	if !exists {
		t.Error("Get() exists = false, want true")
	}
	if value != "value1" {
		t.Errorf("Get() value = %s, want value1", value)
	}

	// Test non-existent key
	_, exists, err = store.Get("nonexistent")
	if err != nil {
		t.Fatalf("Get() for non-existent key failed: %v", err)
	}
	if exists {
		t.Error("Get() for non-existent key exists = true, want false")
	}

	// Test Delete
	err = store.Delete("key1")
	if err != nil {
		t.Fatalf("Delete() failed: %v", err)
	}

	_, exists, err = store.Get("key1")
	if err != nil {
		t.Fatalf("Get() after delete failed: %v", err)
	}
	if exists {
		t.Error("Get() after delete exists = true, want false")
	}
}

func testStoreTTL(t *testing.T, store Store) {
	// Test expiration
	err := store.Set("expiry-key", "expiry-value", 100*time.Millisecond)
	if err != nil {
		t.Fatalf("Set() with TTL failed: %v", err)
	}

	// Should exist immediately
	value, exists, err := store.Get("expiry-key")
	if err != nil {
		t.Fatalf("Get() before expiry failed: %v", err)
	}
	if !exists {
		t.Error("Get() before expiry exists = false, want true")
	}
	if value != "expiry-value" {
		t.Errorf("Get() before expiry value = %s, want expiry-value", value)
	}

	// Wait for expiration
	time.Sleep(150 * time.Millisecond)

	_, exists, err = store.Get("expiry-key")
	if err != nil {
		t.Fatalf("Get() after expiry failed: %v", err)
	}
	if exists {
		t.Error("Get() after expiry exists = true, want false")
	}
}

func testStoreConcurrency(t *testing.T, store Store) {
	// Test concurrent operations
	done := make(chan bool, 10)

	for i := 0; i < 10; i++ {
		go func(i int) {
			key := fmt.Sprintf("concurrent-key-%d", i)
			value := fmt.Sprintf("concurrent-value-%d", i)

			// Set value
			err := store.Set(key, value, time.Hour)
			if err != nil {
				t.Errorf("Concurrent Set() failed: %v", err)
			}

			// Get value
			gotValue, exists, err := store.Get(key)
			if err != nil {
				t.Errorf("Concurrent Get() failed: %v", err)
			}
			if !exists {
				t.Error("Concurrent Get() exists = false, want true")
			}
			if gotValue != value {
				t.Errorf("Concurrent Get() value = %s, want %s", gotValue, value)
			}

			// Delete value
			err = store.Delete(key)
			if err != nil {
				t.Errorf("Concurrent Delete() failed: %v", err)
			}

			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestMemoryStoreSize(t *testing.T) {
	store := NewMemory()
	defer store.Close()

	if store.Size() != 0 {
		t.Errorf("Initial size = %d, want 0", store.Size())
	}

	// Add items
	for i := 0; i < 5; i++ {
		err := store.Set(fmt.Sprintf("key-%d", i), fmt.Sprintf("value-%d", i), time.Hour)
		if err != nil {
			t.Fatalf("Set() failed: %v", err)
		}
	}

	if store.Size() != 5 {
		t.Errorf("Size after adding 5 items = %d, want 5", store.Size())
	}

	// Delete items
	for i := 0; i < 3; i++ {
		err := store.Delete(fmt.Sprintf("key-%d", i))
		if err != nil {
			t.Fatalf("Delete() failed: %v", err)
		}
	}

	if store.Size() != 2 {
		t.Errorf("Size after deleting 3 items = %d, want 2", store.Size())
	}
}

func TestMemoryStoreCleanup(t *testing.T) {
	store := NewMemory()
	defer store.Close()

	// Add items with short TTL
	for i := 0; i < 5; i++ {
		err := store.Set(fmt.Sprintf("cleanup-key-%d", i), fmt.Sprintf("cleanup-value-%d", i), 50*time.Millisecond)
		if err != nil {
			t.Fatalf("Set() failed: %v", err)
		}
	}

	if store.Size() != 5 {
		t.Errorf("Size before cleanup = %d, want 5", store.Size())
	}

	// Wait for expiration
	time.Sleep(100 * time.Millisecond)

	// Trigger cleanup by manually calling removeExpired
	store.removeExpired()

	// Size should be 0 after cleanup
	if store.Size() != 0 {
		t.Errorf("Size after cleanup = %d, want 0", store.Size())
	}
}

func BenchmarkMemorySet(b *testing.B) {
	store := NewMemory()
	defer store.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.Set(fmt.Sprintf("bench-key-%d", i), fmt.Sprintf("bench-value-%d", i), time.Hour)
	}
}

func BenchmarkMemoryGet(b *testing.B) {
	store := NewMemory()
	defer store.Close()

	// Pre-populate
	for i := 0; i < 1000; i++ {
		store.Set(fmt.Sprintf("bench-key-%d", i), fmt.Sprintf("bench-value-%d", i), time.Hour)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.Get(fmt.Sprintf("bench-key-%d", i%1000))
	}
}

func BenchmarkMemoryDelete(b *testing.B) {
	store := NewMemory()
	defer store.Close()

	// Pre-populate more than we'll delete
	for i := 0; i < b.N*2; i++ {
		store.Set(fmt.Sprintf("bench-key-%d", i), fmt.Sprintf("bench-value-%d", i), time.Hour)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.Delete(fmt.Sprintf("bench-key-%d", i))
	}
}
