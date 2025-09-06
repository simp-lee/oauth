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

// Basic example: Google OAuth2/OIDC login with in-memory store and no encryption.
func main() {
	// BaseURL must be the public base URL of your app
	cfg := oauth.DefaultConfig("http://localhost:8080")

	svc, err := oauth.NewService(cfg)
	if err != nil {
		log.Fatalf("failed to create service: %v", err)
	}
	defer svc.Close()

	// Create and register Google provider
	googleProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
		Name:         "google",
		Type:         "google",
		ClientID:     getEnv("GOOGLE_CLIENT_ID", "your-google-client-id"),
		ClientSecret: getEnv("GOOGLE_CLIENT_SECRET", "your-google-client-secret"),
		RedirectURL:  "http://localhost:8080/auth/callback",
		Scopes:       []string{"openid", "profile", "email"},
	})
	if err != nil {
		log.Fatalf("failed to create google provider: %v", err)
	}

	if err := svc.RegisterProvider(googleProvider); err != nil {
		log.Fatalf("failed to register google provider: %v", err)
	}
	defer svc.Close()

	// Start flow: redirect user to provider auth URL
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		url, err := svc.BeginAuth(r.Context(), "google")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, url, http.StatusFound)
	})

	// Complete flow: handle callback and return authenticated user
	http.HandleFunc("/auth/callback/google", func(w http.ResponseWriter, r *http.Request) {
		user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(user)
	})

	log.Println("Server listening on :8080")
	log.Println("Open http://localhost:8080/login to start OAuth flow")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
