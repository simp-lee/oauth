package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/simp-lee/oauth"
	_ "github.com/simp-lee/oauth/providers/wechat" // register WeChat provider
)

// Basic example: WeChat QR login with in-memory store and no encryption.
func main() {
	// BaseURL must be the public base URL of your app
	cfg := oauth.DefaultConfig("http://localhost:8080")
	cfg.AddProvider("wechat",
		getEnv("WECHAT_APP_ID", "your-wechat-app-id"),
		getEnv("WECHAT_APP_SECRET", "your-wechat-app-secret"),
		"snsapi_login",
	)

	svc, err := oauth.NewService(cfg)
	if err != nil {
		log.Fatalf("failed to create service: %v", err)
	}
	defer svc.Close()

	// Start flow: redirect user to provider auth URL
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		url, err := svc.BeginAuth(r.Context(), "wechat")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, url, http.StatusFound)
	})

	// Complete flow: handle callback and return authenticated user
	http.HandleFunc("/auth/callback/wechat", func(w http.ResponseWriter, r *http.Request) {
		user, err := svc.CompleteAuth(r.Context(), "wechat", r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(user)
	})

	log.Println("Server listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// getEnv returns env var or default value.
func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
