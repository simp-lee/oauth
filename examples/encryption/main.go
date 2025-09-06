package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
)

// Example: Enable token encryption and demonstrate decryption helpers.
func main() {
	cfg := oauth.DefaultConfig("http://localhost:8082")

	// Enable encryption by setting encryption key
	cfg.EncryptionKey = getEnv("OAUTH_ENC_KEY", "a-very-strong-secret-key-with-sufficient-length")

	svc, err := oauth.NewService(cfg)
	if err != nil {
		log.Fatalf("create service: %v", err)
	}
	defer svc.Close()

	// Create and register WeChat provider
	wechatProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
		Name:         "wechat",
		Type:         "wechat",
		ClientID:     os.Getenv("WECHAT_APP_ID"),
		ClientSecret: os.Getenv("WECHAT_APP_SECRET"),
		RedirectURL:  "http://localhost:8082/auth/callback/wechat",
		Scopes:       []string{"snsapi_login"},
		Extra:        map[string]string{"language": "zh_CN"},
	})
	if err != nil {
		log.Fatalf("create wechat provider: %v", err)
	}

	if err := svc.RegisterProvider(wechatProvider); err != nil {
		log.Fatalf("register wechat provider: %v", err)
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

		// Decrypt tokens for immediate usage (e.g., calling provider APIs)
		// Note: We now decrypt directly using the user's method
		if svc.IsEncryptionEnabled() {
			encryption := oauth.NewAESTokenEncryptionFromString("32-byte-key-for-encryption-demo")
			if err := user.DecryptSensitiveFields(encryption); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(user)
	})

	log.Println("Server listening on :8082")
	log.Fatal(http.ListenAndServe(":8082", nil))
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
