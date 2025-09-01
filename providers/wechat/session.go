package wechat

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/simp-lee/oauth"
)

// Session represents a WeChat OAuth session.
type Session struct {
	AuthURL      string    `json:"auth_url"`
	Code         string    `json:"code"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	OpenID       string    `json:"openid"`
	UnionID      string    `json:"unionid,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	State        string    `json:"state"`
}

// GetAuthURL returns the authorization URL.
func (s *Session) GetAuthURL() (string, error) {
	if s.AuthURL == "" {
		return "", fmt.Errorf("auth URL not set")
	}
	return s.AuthURL, nil
}

// Authorize handles the OAuth callback and exchanges code for tokens.
func (s *Session) Authorize(ctx context.Context, provider oauth.Provider, params url.Values) (string, error) {
	return s.authorize(ctx, provider, params)
}

func (s *Session) authorize(ctx context.Context, provider oauth.Provider, params url.Values) (string, error) {
	// CSRF protection: validate state if present
	if retState := params.Get("state"); s.State != "" && retState != s.State {
		return "", fmt.Errorf("invalid state parameter")
	}

	code := params.Get("code")
	if code == "" {
		// Check for WeChat error
		errCode := params.Get("errcode")
		errMsg := params.Get("errmsg")
		if errCode != "" {
			return "", fmt.Errorf("WeChat OAuth error: %s (code: %s)", errMsg, errCode)
		}
		return "", fmt.Errorf("authorization code not found")
	}

	s.Code = code

	// Get WeChat provider
	wechatProvider, ok := provider.(*Provider)
	if !ok {
		return "", fmt.Errorf("invalid provider type")
	}

	// Exchange code for access token
	tokenURL := fmt.Sprintf("%s?appid=%s&secret=%s&code=%s&grant_type=authorization_code",
		wechatProvider.TokenURL, wechatProvider.ClientID, wechatProvider.ClientSecret, code)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to build token request: %w", err)
	}
	resp, err := wechatProvider.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to exchange code for token: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var apiErr struct {
			ErrCode int    `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.ErrCode != 0 {
			return "", oauth.NewProviderError("wechat", fmt.Sprintf("%d", apiErr.ErrCode), apiErr.ErrMsg)
		}
		return "", fmt.Errorf("WeChat API returned status %d on token exchange", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		OpenID       string `json:"openid"`
		Scope        string `json:"scope"`
		UnionID      string `json:"unionid,omitempty"`
		ErrCode      int    `json:"errcode"`
		ErrMsg       string `json:"errmsg"`
	}

	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("failed to parse token response: %w", err)
	}

	// Check for API errors
	if tokenResp.ErrCode != 0 {
		return "", oauth.NewProviderError("wechat", fmt.Sprintf("%d", tokenResp.ErrCode), tokenResp.ErrMsg)
	}

	// Validate required fields
	if tokenResp.AccessToken == "" {
		return "", fmt.Errorf("access token not received")
	}
	if tokenResp.OpenID == "" {
		return "", fmt.Errorf("openid not received")
	}

	// Update session with token information
	s.AccessToken = tokenResp.AccessToken
	s.RefreshToken = tokenResp.RefreshToken
	s.OpenID = tokenResp.OpenID
	s.UnionID = tokenResp.UnionID

	// Set expiration time
	if tokenResp.ExpiresIn > 0 {
		s.ExpiresAt = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	} else {
		// Default expiration if not provided (WeChat tokens typically last 2 hours)
		s.ExpiresAt = time.Now().Add(2 * time.Hour)
	}

	return s.AccessToken, nil
}

// Marshal serializes the session to JSON.
func (s *Session) Marshal() string {
	data, _ := json.Marshal(s)
	return string(data)
}
