package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
	"github.com/simp-lee/oauth/sessionstore"
)

// Example: Use Redis session store (recommended for multi-instance deployments).
func main() {
	cfg := oauth.DefaultConfig("http://localhost:8081")
	cfg.HTTPTimeout = 20 * time.Second

	// Create Redis client and store
	rdb := redis.NewClient(&redis.Options{
		Addr:     getEnv("REDIS_ADDR", "localhost:6379"),
		Password: os.Getenv("REDIS_PASSWORD"),
		DB:       0,
	})
	store, err := sessionstore.NewRedis(rdb, context.Background())
	if err != nil {
		log.Fatalf("Failed to create Redis store: %v", err)
	}

	svc, err := oauth.NewService(cfg, store)
	if err != nil {
		log.Fatalf("create service: %v", err)
	}
	defer svc.Close()

	// Register WeChat provider
	wechatProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
		Name:         "wechat",
		Type:         "wechat",
		ClientID:     os.Getenv("WECHAT_APP_ID"),
		ClientSecret: os.Getenv("WECHAT_APP_SECRET"),
		Scopes:       []string{"snsapi_login"},
	})
	if err != nil {
		log.Fatalf("create WeChat provider: %v", err)
	}
	if err := svc.RegisterProvider(wechatProvider); err != nil {
		log.Fatalf("register WeChat provider: %v", err)
	}

	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		url, err := svc.BeginAuth(r.Context(), "wechat")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		http.Redirect(w, r, url, http.StatusFound)
	})

	http.HandleFunc("/auth/callback/wechat", func(w http.ResponseWriter, r *http.Request) {
		user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(user)
	})

	log.Println("Server listening on :8081")
	log.Fatal(http.ListenAndServe(":8081", nil))
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
