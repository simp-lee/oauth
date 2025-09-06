package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	oauth "github.com/simp-lee/oauth"
)

// GoogleProvider implements OAuth2 authentication for Google
type GoogleProvider struct {
	*oauth.BaseProvider
}

// NewGoogleProvider creates a new Google provider
func NewGoogleProvider(ctx context.Context, config oauth.ProviderConfig) (*GoogleProvider, error) {
	// Google OAuth2 config
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint:     google.Endpoint,
		Scopes:       config.Scopes,
		RedirectURL:  config.RedirectURL,
	}

	// Default scopes for Google
	if len(oauth2Config.Scopes) == 0 {
		oauth2Config.Scopes = []string{"openid", "profile", "email"}
	}

	// Setup OIDC provider
	oidcProvider, err := oidc.NewProvider(ctx, "https://accounts.google.com")
	if err != nil {
		return nil, fmt.Errorf("failed to create Google OIDC provider: %w", err)
	}

	// Use instance name from config, auto-generate if not provided
	instanceName := config.Name
	if instanceName == "" {
		instanceName = "google" // Auto-generate standard name
	}

	baseProvider := oauth.NewProvider(instanceName, oauth2Config, oidcProvider)

	return &GoogleProvider{
		BaseProvider: baseProvider,
	}, nil
}

// FetchUser retrieves user information from Google
func (p *GoogleProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*oauth.User, error) {
	client := p.OAuth2Config().Client(ctx, token)

	resp, err := client.Get("https://www.googleapis.com/oauth2/v2/userinfo")
	if err != nil {
		return nil, fmt.Errorf("failed to get user info: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get user info: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var googleUser struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		VerifiedEmail bool   `json:"verified_email"`
		Name          string `json:"name"`
		GivenName     string `json:"given_name"`
		FamilyName    string `json:"family_name"`
		Picture       string `json:"picture"`
		Locale        string `json:"locale"`
	}

	if err := json.Unmarshal(body, &googleUser); err != nil {
		return nil, fmt.Errorf("failed to unmarshal user info: %w", err)
	}

	user := &oauth.User{
		UserID:    googleUser.ID,
		Email:     googleUser.Email,
		Name:      googleUser.Name,
		FirstName: googleUser.GivenName,
		LastName:  googleUser.FamilyName,
		AvatarURL: googleUser.Picture,
		Token:     token,
		RawData:   make(map[string]any),
	}

	// Store raw data (ignore errors as this is for debugging only)
	if err := json.Unmarshal(body, &user.RawData); err != nil {
		// Raw data unmarshaling is optional, just initialize empty map
		user.RawData = make(map[string]any)
	}

	// Handle OIDC ID token if available
	if p.OIDCProvider() != nil {
		if idTokenRaw, ok := token.Extra("id_token").(string); ok {
			user.IDToken = idTokenRaw

			// Validate and parse ID token
			if idToken, err := p.ValidateIDToken(ctx, idTokenRaw); err == nil {
				idToken.Claims(&user.IDClaimsRaw)
			}
		}
	}

	return user, nil
}
