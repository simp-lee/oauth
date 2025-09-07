package providers

import (
	"context"
	"fmt"
	"maps"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	oauth "github.com/simp-lee/oauth"
)

// OIDCProvider implements a generic OIDC provider using issuer discovery
type OIDCProvider struct {
	*oauth.BaseProvider
}

// NewOIDCProvider creates a new generic OIDC provider using issuer discovery
func NewOIDCProvider(ctx context.Context, config oauth.ProviderConfig) (*OIDCProvider, error) {
	if config.IssuerURL == "" {
		return nil, fmt.Errorf("oauth oidc: issuer_url is required")
	}

	// Discover OIDC endpoints
	oidcProvider, err := oidc.NewProvider(ctx, config.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oauth oidc: failed to discover endpoints from %s: %w", config.IssuerURL, err)
	}

	// Create OAuth2 config using discovered endpoints
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint:     oidcProvider.Endpoint(),
		Scopes:       config.Scopes,
		RedirectURL:  config.RedirectURL,
	}

	// Default scopes for OIDC
	if len(oauth2Config.Scopes) == 0 {
		oauth2Config.Scopes = []string{"openid", "profile", "email"}
	}

	// Use instance name from config
	instanceName := config.Name
	if instanceName == "" {
		instanceName = "oidc" // fallback for backward compatibility
	}

	baseProvider := oauth.NewProvider(instanceName, oauth2Config, oidcProvider)

	return &OIDCProvider{
		BaseProvider: baseProvider,
	}, nil
}

// FetchUser retrieves user information from the OIDC provider
func (p *OIDCProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*oauth.User, error) {
	if p.OIDCProvider() == nil {
		return nil, oauth.ErrOIDCNotSupported
	}

	user := &oauth.User{
		Token:   token,
		RawData: make(map[string]any),
	}

	// Handle OIDC ID token
	if idTokenRaw, ok := token.Extra("id_token").(string); ok {
		user.IDToken = idTokenRaw

		// Validate and parse ID token
		idToken, err := p.ValidateIDToken(ctx, idTokenRaw)
		if err != nil {
			return nil, fmt.Errorf("oauth oidc: failed to validate ID token: %w", err)
		}

		// Extract standard claims
		var claims struct {
			Subject           string `json:"sub"`
			Email             string `json:"email"`
			EmailVerified     bool   `json:"email_verified"`
			Name              string `json:"name"`
			GivenName         string `json:"given_name"`
			FamilyName        string `json:"family_name"`
			PreferredUsername string `json:"preferred_username"`
			Picture           string `json:"picture"`
			Locale            string `json:"locale"`
		}

		if err := idToken.Claims(&claims); err != nil {
			return nil, fmt.Errorf("oauth oidc: failed to extract claims from ID token: %w", err)
		}

		// Map claims to user
		user.UserID = claims.Subject
		user.Email = claims.Email
		user.Name = claims.Name
		user.FirstName = claims.GivenName
		user.LastName = claims.FamilyName
		user.NickName = claims.PreferredUsername
		user.AvatarURL = claims.Picture

		// Store all claims in RawData
		idToken.Claims(&user.IDClaimsRaw)
	}

	// Try to fetch additional user info from userinfo endpoint if needed
	if user.UserID == "" || user.Email == "" {
		if userInfo, err := p.fetchUserInfo(ctx, token); err == nil {
			// Extract claims from userinfo
			var userInfoClaims struct {
				Subject string `json:"sub"`
				Email   string `json:"email"`
				Name    string `json:"name"`
			}

			if err := userInfo.Claims(&userInfoClaims); err == nil {
				// Merge userinfo data
				if user.UserID == "" {
					user.UserID = userInfoClaims.Subject
				}
				if user.Email == "" {
					user.Email = userInfoClaims.Email
				}
				if user.Name == "" {
					user.Name = userInfoClaims.Name
				}

				// Store all userinfo claims in raw data
				var allClaims map[string]interface{}
				if err := userInfo.Claims(&allClaims); err == nil {
					maps.Copy(user.RawData, allClaims)
				}
			}
		}
	}

	return user, nil
}

// fetchUserInfo fetches user information from OIDC UserInfo endpoint
func (p *OIDCProvider) fetchUserInfo(ctx context.Context, token *oauth2.Token) (*oidc.UserInfo, error) {
	return p.OIDCProvider().UserInfo(ctx, oauth2.StaticTokenSource(token))
}
