package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"

	oauth "github.com/simp-lee/oauth"
)

// GitHubProvider implements OAuth2 authentication for GitHub
type GitHubProvider struct {
	*oauth.BaseProvider
}

// newGitHubProvider creates a new GitHub provider
// Note: ctx parameter is currently unused but maintained for API consistency
func newGitHubProvider(_ context.Context, config oauth.ProviderConfig) (*GitHubProvider, error) {
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint:     endpoints.GitHub,
		Scopes:       config.Scopes,
		RedirectURL:  config.RedirectURL,
	}

	// Default scopes for GitHub
	if len(oauth2Config.Scopes) == 0 {
		oauth2Config.Scopes = []string{"user:email"}
	}

	// Use instance name from config, auto-generate if not provided
	instanceName := config.Name
	if instanceName == "" {
		instanceName = "github" // Auto-generate standard name
	}

	baseProvider := oauth.NewProvider(instanceName, oauth2Config)

	return &GitHubProvider{
		BaseProvider: baseProvider,
	}, nil
}

// FetchUser retrieves user information from GitHub
func (p *GitHubProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*oauth.User, error) {
	client := p.OAuth2Config().Client(ctx, token)

	// Get user info
	resp, err := client.Get("https://api.github.com/user")
	if err != nil {
		return nil, fmt.Errorf("oauth github: failed to get user info: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth github: failed to get user info: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("oauth github: failed to read response: %w", err)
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
		return nil, fmt.Errorf("oauth github: failed to unmarshal user info: %w", err)
	}

	user := &oauth.User{
		UserID:    fmt.Sprintf("%d", githubUser.ID),
		Email:     githubUser.Email,
		Name:      githubUser.Name,
		NickName:  githubUser.Login,
		AvatarURL: githubUser.AvatarURL,
		Location:  githubUser.Location,
		Token:     token,
		RawData:   make(map[string]any),
	}

	// Store raw data (ignore errors as this is for debugging only)
	if err := json.Unmarshal(body, &user.RawData); err != nil {
		// Raw data unmarshaling is optional, just initialize empty map
		user.RawData = make(map[string]any)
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
		return "", fmt.Errorf("oauth github: failed to get emails: %s", resp.Status)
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

	return "", fmt.Errorf("oauth github: no primary email found")
}
