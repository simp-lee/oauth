package sessionstore

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis implements Store interface using go-redis/redis client.
// This provides a simple, direct Redis store for OAuth session data.
type Redis struct {
	client *redis.Client
	ctx    context.Context
}

// NewRedis creates a new Redis-based store using go-redis client.
// This is the recommended Redis store for OAuth sessions.
// Returns an error if client is nil to prevent configuration errors.
//
// Example:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
//	defer cancel()
//	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
//	store, err := sessionstore.NewRedis(rdb, ctx)
//	if err != nil {
//		log.Fatal(err)
//	}
//	service, _ := oauth.NewService(config, store)
func NewRedis(client *redis.Client, ctx context.Context) (*Redis, error) {
	if client == nil {
		return nil, fmt.Errorf("redis client cannot be nil")
	}
	return &Redis{
		client: client,
		ctx:    ctx,
	}, nil
}

// Set stores a value with the specified TTL.
func (r *Redis) Set(key, value string, ttl time.Duration) error {
	return r.client.Set(r.ctx, key, value, ttl).Err()
}

// Get retrieves a value by key. Returns exists=false if the key doesn't exist or has expired.
func (r *Redis) Get(key string) (value string, exists bool, err error) {
	val, err := r.client.Get(r.ctx, key).Result()
	if err != nil {
		// Handle redis.Nil (key not found) as exists=false, not an error
		if err == redis.Nil {
			return "", false, nil
		}
		return "", false, err
	}
	return val, true, nil
}

// Delete removes a key from storage.
func (r *Redis) Delete(key string) error {
	return r.client.Del(r.ctx, key).Err()
}

// Close closes the Redis connection.
func (r *Redis) Close() error {
	if r.client != nil {
		return r.client.Close()
	}
	return nil
}
