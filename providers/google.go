package providers

import (
	"context"
	"fmt"
	"maps"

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
		return nil, fmt.Errorf("oauth google: failed to create OIDC provider: %w", err)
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

// FetchUser retrieves user information from Google using OIDC standards
func (p *GoogleProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*oauth.User, error) {
	if p.OIDCProvider() == nil {
		return nil, oauth.ErrOIDCNotSupported
	}

	user := &oauth.User{
		Token:   token,
		RawData: make(map[string]any),
	}

	// Handle OIDC ID token - Google always provides this
	if idTokenRaw, ok := token.Extra("id_token").(string); ok {
		user.IDToken = idTokenRaw

		// Validate and parse ID token
		idToken, err := p.ValidateIDToken(ctx, idTokenRaw)
		if err != nil {
			return nil, fmt.Errorf("oauth google: failed to validate ID token: %w", err)
		}

		// Extract Google-specific claims from ID token
		var claims struct {
			Subject       string `json:"sub"`
			Email         string `json:"email"`
			EmailVerified bool   `json:"email_verified"`
			Name          string `json:"name"`
			GivenName     string `json:"given_name"`
			FamilyName    string `json:"family_name"`
			Picture       string `json:"picture"`
			Locale        string `json:"locale"`
		}

		if err := idToken.Claims(&claims); err != nil {
			return nil, fmt.Errorf("oauth google: failed to extract claims from ID token: %w", err)
		}

		// Map ID token claims to user
		user.UserID = claims.Subject
		user.Email = claims.Email
		user.Name = claims.Name
		user.FirstName = claims.GivenName
		user.LastName = claims.FamilyName
		user.AvatarURL = claims.Picture

		// Store all ID token claims
		idToken.Claims(&user.IDClaimsRaw)
	}

	// For Google, ID token usually contains all needed information,
	// but we can optionally fetch from UserInfo endpoint for completeness
	if user.UserID == "" || user.Email == "" {
		userInfo, err := p.OIDCProvider().UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err == nil {
			// Extract claims from UserInfo endpoint
			var userInfoClaims struct {
				Subject string `json:"sub"`
				Email   string `json:"email"`
				Name    string `json:"name"`
			}

			if err := userInfo.Claims(&userInfoClaims); err == nil {
				// Fill missing fields
				if user.UserID == "" {
					user.UserID = userInfoClaims.Subject
				}
				if user.Email == "" {
					user.Email = userInfoClaims.Email
				}
				if user.Name == "" {
					user.Name = userInfoClaims.Name
				}

				// Store UserInfo claims in raw data
				var allClaims map[string]any
				if err := userInfo.Claims(&allClaims); err == nil {
					maps.Copy(user.RawData, allClaims)
				}
			}
		}
	}

	return user, nil
}
