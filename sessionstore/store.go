// Package sessionstore provides storage interfaces and implementations
// for OAuth temporary session data.
package sessionstore

import "time"

// Store defines a minimal TTL key-value store contract for OAuth transient data
// such as state and session blobs. Implementations should be safe for
// concurrent use by multiple goroutines.
type Store interface {
	// Set stores value with TTL duration
	Set(key, value string, ttl time.Duration) error
	// Get retrieves a value; exists=false if missing/expired
	Get(key string) (value string, exists bool, err error)
	// Delete removes a key (idempotent)
	Delete(key string) error
	// Close releases resources
	Close() error
}
