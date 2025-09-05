package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// GoogleProvider implements OAuth2 authentication for Google
type GoogleProvider struct {
	*BaseProvider
}

// NewGoogleProvider creates a new Google provider
func NewGoogleProvider(ctx context.Context, config ProviderConfig) (*GoogleProvider, error) {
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

	// Use instance name from config
	instanceName := config.Name
	if instanceName == "" {
		instanceName = "google" // fallback for backward compatibility
	}

	baseProvider := NewProvider(instanceName, oauth2Config, oidcProvider)

	return &GoogleProvider{
		BaseProvider: baseProvider,
	}, nil
}

// FetchUser retrieves user information from Google
func (p *GoogleProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	// Use the token to get user info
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

	user := &User{
		Provider:  "google",
		UserID:    googleUser.ID,
		Email:     googleUser.Email,
		Name:      googleUser.Name,
		FirstName: googleUser.GivenName,
		LastName:  googleUser.FamilyName,
		AvatarURL: googleUser.Picture,
		Token:     token,
		RawData:   make(map[string]any),
	}

	// Store raw data
	if err := json.Unmarshal(body, &user.RawData); err == nil {
		// Successfully stored raw data
	}

	// Handle OIDC ID token if available
	if p.OIDCProvider() != nil {
		if idTokenRaw, ok := token.Extra("id_token").(string); ok {
			user.IDToken = idTokenRaw

			// Validate and parse ID token
			idToken, err := p.ValidateIDToken(ctx, idTokenRaw)
			if err == nil {
				user.IDClaims = idToken
				// Extract claims to IDClaimsRaw for JSON serialization
				if err := idToken.Claims(&user.IDClaimsRaw); err == nil {
					// Successfully extracted claims
				}
			}
		}
	}

	return user, nil
}

// GitHubProvider implements OAuth2 authentication for GitHub
type GitHubProvider struct {
	*BaseProvider
}

// NewGitHubProvider creates a new GitHub provider
func NewGitHubProvider(ctx context.Context, config ProviderConfig) (*GitHubProvider, error) {
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://github.com/login/oauth/authorize",
			TokenURL: "https://github.com/login/oauth/access_token",
		},
		Scopes:      config.Scopes,
		RedirectURL: config.RedirectURL,
	}

	// Default scopes for GitHub
	if len(oauth2Config.Scopes) == 0 {
		oauth2Config.Scopes = []string{"user:email"}
	}

	// Use instance name from config
	instanceName := config.Name
	if instanceName == "" {
		instanceName = "github" // fallback for backward compatibility
	}

	baseProvider := NewProvider(instanceName, oauth2Config)

	return &GitHubProvider{
		BaseProvider: baseProvider,
	}, nil
}

// FetchUser retrieves user information from GitHub
func (p *GitHubProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	client := p.OAuth2Config().Client(ctx, token)

	// Get user info
	resp, err := client.Get("https://api.github.com/user")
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

	var githubUser struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		Email     string `json:"email"`
		AvatarURL string `json:"avatar_url"`
		Location  string `json:"location"`
	}

	if err := json.Unmarshal(body, &githubUser); err != nil {
		return nil, fmt.Errorf("failed to unmarshal user info: %w", err)
	}

	user := &User{
		Provider:  "github",
		UserID:    fmt.Sprintf("%d", githubUser.ID),
		Email:     githubUser.Email,
		Name:      githubUser.Name,
		NickName:  githubUser.Login,
		AvatarURL: githubUser.AvatarURL,
		Location:  githubUser.Location,
		Token:     token,
		RawData:   make(map[string]any),
	}

	// Store raw data
	if err := json.Unmarshal(body, &user.RawData); err == nil {
		// Successfully stored raw data
	}

	// Get user emails if email is empty and we have the right scope
	if user.Email == "" {
		if email, err := p.fetchPrimaryEmail(ctx, client); err == nil {
			user.Email = email
		}
	}

	return user, nil
}

// fetchPrimaryEmail fetches the primary email from GitHub
func (p *GitHubProvider) fetchPrimaryEmail(ctx context.Context, client *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/user/emails", nil)
	if err != nil {
		return "", err
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to get emails: %s", resp.Status)
	}

	var emails []struct {
		Email   string `json:"email"`
		Primary bool   `json:"primary"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&emails); err != nil {
		return "", err
	}

	for _, email := range emails {
		if email.Primary {
			return email.Email, nil
		}
	}

	return "", fmt.Errorf("no primary email found")
}

// GenericOIDCProvider implements a generic OIDC provider using issuer discovery
type GenericOIDCProvider struct {
	*BaseProvider
}

// NewGenericOIDCProvider creates a new generic OIDC provider using issuer discovery
func NewGenericOIDCProvider(ctx context.Context, config ProviderConfig) (*GenericOIDCProvider, error) {
	if config.IssuerURL == "" {
		return nil, fmt.Errorf("issuer_url is required for generic OIDC provider")
	}

	// Discover OIDC endpoints
	oidcProvider, err := oidc.NewProvider(ctx, config.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("failed to discover OIDC endpoints from %s: %w", config.IssuerURL, err)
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
		instanceName = "generic-oidc" // fallback for backward compatibility
	}

	baseProvider := NewProvider(instanceName, oauth2Config, oidcProvider)

	return &GenericOIDCProvider{
		BaseProvider: baseProvider,
	}, nil
}

// FetchUser retrieves user information from the generic OIDC provider
func (p *GenericOIDCProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	if p.OIDCProvider() == nil {
		return nil, ErrOIDCNotSupported
	}

	user := &User{
		Provider: "generic-oidc",
		Token:    token,
		RawData:  make(map[string]any),
	}

	// Handle OIDC ID token
	if idTokenRaw, ok := token.Extra("id_token").(string); ok {
		user.IDToken = idTokenRaw

		// Validate and parse ID token
		idToken, err := p.ValidateIDToken(ctx, idTokenRaw)
		if err != nil {
			return nil, fmt.Errorf("failed to validate ID token: %w", err)
		}

		user.IDClaims = idToken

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
			return nil, fmt.Errorf("failed to extract claims from ID token: %w", err)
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
		if err := idToken.Claims(&user.IDClaimsRaw); err == nil {
			// Successfully extracted raw claims
		}
	}

	// Try to fetch additional user info from userinfo endpoint if no sufficient data from ID token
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
func (p *GenericOIDCProvider) fetchUserInfo(ctx context.Context, token *oauth2.Token) (*oidc.UserInfo, error) {
	return p.OIDCProvider().UserInfo(ctx, oauth2.StaticTokenSource(token))
}
