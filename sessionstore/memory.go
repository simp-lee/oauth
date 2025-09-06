package sessionstore

import (
	"sync"
	"time"
)

// memoryItem represents a stored item with expiration
type memoryItem struct {
	value     string
	expiresAt time.Time
}

// Memory implements Store interface using in-memory storage.
// It's safe for concurrent use and automatically cleans up expired items.
type Memory struct {
	items    map[string]*memoryItem
	mu       sync.RWMutex
	cleanup  *time.Ticker
	done     chan struct{}
	stopOnce sync.Once
}

// NewMemory creates a new memory-based store.
// It starts a background goroutine to clean up expired items every minute.
func NewMemory() *Memory {
	m := &Memory{
		items:   make(map[string]*memoryItem),
		cleanup: time.NewTicker(time.Minute),
		done:    make(chan struct{}),
	}

	// Start cleanup goroutine
	go m.cleanupExpired()

	return m
}

// Set stores a value with the specified TTL.
func (m *Memory) Set(key, value string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.items[key] = &memoryItem{
		value:     value,
		expiresAt: time.Now().Add(ttl),
	}

	return nil
}

// Get retrieves a value by key. Returns exists=false if the key doesn't exist or has expired.
func (m *Memory) Get(key string) (value string, exists bool, err error) {
	m.mu.RLock()
	item, ok := m.items[key]
	m.mu.RUnlock()

	if !ok {
		return "", false, nil
	}

	// Check if expired
	if time.Now().After(item.expiresAt) {
		// Remove expired item
		m.mu.Lock()
		delete(m.items, key)
		m.mu.Unlock()
		return "", false, nil
	}

	return item.value, true, nil
}

// Delete removes a key from storage.
func (m *Memory) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.items, key)
	return nil
}

// Close stops the cleanup goroutine and clears all data.
func (m *Memory) Close() error {
	if m.cleanup != nil {
		m.cleanup.Stop()
	}

	// Signal cleanup goroutine to stop (idempotent)
	m.stopOnce.Do(func() {
		close(m.done)
	})

	// Clear all items
	m.mu.Lock()
	m.items = make(map[string]*memoryItem)
	m.mu.Unlock()

	return nil
}

// size returns the number of items currently stored (including expired but not yet cleaned up items).
// This is used internally for testing purposes.
func (m *Memory) size() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.items)
}

// cleanupExpired removes expired items in the background.
func (m *Memory) cleanupExpired() {
	for {
		select {
		case <-m.cleanup.C:
			m.removeExpired()
		case <-m.done:
			return
		}
	}
}

// removeExpired removes all expired items from storage.
func (m *Memory) removeExpired() {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, item := range m.items {
		if now.After(item.expiresAt) {
			delete(m.items, key)
		}
	}
}
