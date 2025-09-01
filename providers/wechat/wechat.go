// Package wechat implements WeChat Open Platform OAuth 2.0 provider.
// It supports WeChat QR code login for web applications using the snsapi_login scope.
package wechat

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/simp-lee/oauth"
)

const (
	// WeChat OAuth URLs
	defaultAuthURL     = "https://open.weixin.qq.com/connect/qrconnect"
	defaultTokenURL    = "https://api.weixin.qq.com/sns/oauth2/access_token"
	defaultRefreshURL  = "https://api.weixin.qq.com/sns/oauth2/refresh_token"
	defaultUserInfoURL = "https://api.weixin.qq.com/sns/userinfo"

	// Provider name
	providerName = "wechat"
)

// Provider implements OAuth provider for WeChat Open Platform.
type Provider struct {
	ClientID     string
	ClientSecret string
	CallbackURL  string
	Scopes       []string
	Language     string // userinfo language: zh_CN, zh_TW, en
	httpClient   *http.Client

	// Custom URLs (optional)
	AuthURL     string
	TokenURL    string
	RefreshURL  string
	UserInfoURL string
}

// New creates a new WeChat OAuth provider.
func New(config oauth.ProviderConfig) *Provider {
	// Sanitize language setting
	language := sanitizeLanguage(config.Extra["language"])

	// For WeChat QR Connect, scope must be exactly snsapi_login
	scopes := config.Scopes
	if len(scopes) == 0 || !containsScope(scopes, "snsapi_login") {
		scopes = []string{"snsapi_login"}
	}

	return &Provider{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Scopes:       scopes,
		Language:     language,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		AuthURL:     coalesce(config.AuthURL, defaultAuthURL),
		TokenURL:    coalesce(config.TokenURL, defaultTokenURL),
		RefreshURL:  coalesce(config.Extra["refresh_url"], defaultRefreshURL),
		UserInfoURL: coalesce(config.UserInfoURL, defaultUserInfoURL),
	}
}

// Name returns the provider name.
func (p *Provider) Name() string {
	return providerName
}

// SetCallbackURL sets the callback URL.
func (p *Provider) SetCallbackURL(url string) {
	p.CallbackURL = url
}

// SetHTTPClient allows the Service to inject its shared HTTP client.
func (p *Provider) SetHTTPClient(client *http.Client) {
	if client != nil {
		p.httpClient = client
	}
}

// BeginAuth starts the OAuth flow.
func (p *Provider) BeginAuth(ctx context.Context, state string) (oauth.Session, error) {
	if p.CallbackURL == "" {
		return nil, fmt.Errorf("callback URL not set")
	}

	params := url.Values{}
	params.Set("appid", p.ClientID)
	params.Set("redirect_uri", p.CallbackURL)
	params.Set("response_type", "code")
	params.Set("scope", strings.Join(p.Scopes, ","))
	params.Set("state", state)

	// Convert language format for auth URL (zh_CN -> cn). Note: some docs may not require this param.
	// TODO: Confirm necessity of lang in OAuth authorize URL for QR Connect.
	authLang := convertLanguageForAuth(p.Language)
	params.Set("lang", authLang)

	// WeChat requires the #wechat_redirect fragment
	authURL := p.AuthURL + "?" + params.Encode() + "#wechat_redirect"

	return &Session{
		AuthURL: authURL,
		State:   state,
	}, nil
}

// FetchUser retrieves user information.
func (p *Provider) FetchUser(ctx context.Context, session oauth.Session) (*oauth.User, error) {
	sess, ok := session.(*Session)
	if !ok {
		return nil, fmt.Errorf("invalid session type")
	}

	if sess.AccessToken == "" {
		return nil, fmt.Errorf("access token is required")
	}

	if sess.OpenID == "" {
		return nil, fmt.Errorf("openid is required")
	}

	// Build user info URL
	userInfoURL := fmt.Sprintf("%s?access_token=%s&openid=%s&lang=%s",
		p.UserInfoURL, sess.AccessToken, sess.OpenID, p.Language)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build user info request: %w", err)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to get user info: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		// Try parse error payload
		var apiErr struct {
			ErrCode int    `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.ErrCode != 0 {
			return nil, oauth.NewProviderError("wechat", fmt.Sprintf("%d", apiErr.ErrCode), apiErr.ErrMsg)
		}
		return nil, fmt.Errorf("WeChat API returned status %d", resp.StatusCode)
	}

	var userInfo struct {
		OpenID     string `json:"openid"`
		Nickname   string `json:"nickname"`
		Sex        int    `json:"sex"` // 1=male, 2=female, 0=unknown
		Province   string `json:"province"`
		City       string `json:"city"`
		Country    string `json:"country"`
		HeadImgURL string `json:"headimgurl"`
		UnionID    string `json:"unionid"`
		ErrCode    int    `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
	}

	if err := json.Unmarshal(body, &userInfo); err != nil {
		return nil, fmt.Errorf("failed to parse user info: %w", err)
	}

	// Check for API errors
	if userInfo.ErrCode != 0 {
		return nil, oauth.NewProviderError("wechat", fmt.Sprintf("%d", userInfo.ErrCode), userInfo.ErrMsg)
	}

	// Build location string
	// Build a clean location string without trailing commas
	parts := make([]string, 0, 3)
	if strings.TrimSpace(userInfo.Country) != "" {
		parts = append(parts, userInfo.Country)
	}
	if strings.TrimSpace(userInfo.Province) != "" {
		parts = append(parts, userInfo.Province)
	}
	if strings.TrimSpace(userInfo.City) != "" {
		parts = append(parts, userInfo.City)
	}
	location := strings.Join(parts, ", ")

	// Build user object
	user := &oauth.User{
		Provider:     providerName,
		UserID:       userInfo.OpenID,
		Name:         userInfo.Nickname,
		NickName:     userInfo.Nickname,
		AvatarURL:    userInfo.HeadImgURL,
		Location:     location,
		AccessToken:  sess.AccessToken,
		RefreshToken: sess.RefreshToken,
		ExpiresAt:    &sess.ExpiresAt,
		RawData: map[string]any{
			"openid":     userInfo.OpenID,
			"unionid":    userInfo.UnionID,
			"nickname":   userInfo.Nickname,
			"sex":        userInfo.Sex,
			"province":   userInfo.Province,
			"city":       userInfo.City,
			"country":    userInfo.Country,
			"headimgurl": userInfo.HeadImgURL,
		},
	}

	return user, nil
}

// RefreshToken refreshes an access token.
func (p *Provider) RefreshToken(ctx context.Context, refreshToken string) (*oauth.Token, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("refresh token is required")
	}

	refreshURL := fmt.Sprintf("%s?appid=%s&grant_type=refresh_token&refresh_token=%s",
		p.RefreshURL, p.ClientID, refreshToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, refreshURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build refresh request: %w", err)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read refresh response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		// Try parse error payload
		var apiErr struct {
			ErrCode int    `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.ErrCode != 0 {
			return nil, oauth.NewProviderError("wechat", fmt.Sprintf("%d", apiErr.ErrCode), apiErr.ErrMsg)
		}
		return nil, fmt.Errorf("WeChat API returned status %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		OpenID       string `json:"openid"`
		Scope        string `json:"scope"`
		ErrCode      int    `json:"errcode"`
		ErrMsg       string `json:"errmsg"`
	}

	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse refresh response: %w", err)
	}

	if tokenResp.ErrCode != 0 {
		return nil, oauth.NewProviderError("wechat", fmt.Sprintf("%d", tokenResp.ErrCode), tokenResp.ErrMsg)
	}

	tok := &oauth.Token{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    tokenResp.ExpiresIn,
		Scope:        tokenResp.Scope,
	}
	if tok.ExpiresIn > 0 {
		expires := time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
		tok.ExpiresAt = &expires
	}
	return tok, nil
}

// UnmarshalSession creates a session from marshaled data.
func (p *Provider) UnmarshalSession(data string) (oauth.Session, error) {
	session := &Session{}
	if err := json.Unmarshal([]byte(data), session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}
	return session, nil
}

// Helper functions

// sanitizeLanguage ensures language is valid for WeChat API.
func sanitizeLanguage(lang string) string {
	switch strings.ToLower(lang) {
	case "zh_cn", "zh-cn", "cn", "chinese":
		return "zh_CN"
	case "zh_tw", "zh-tw", "tw", "traditional":
		return "zh_TW"
	case "en", "english":
		return "en"
	default:
		return "zh_CN" // Default to simplified Chinese
	}
}

// convertLanguageForAuth converts user info language format to auth URL format.
func convertLanguageForAuth(lang string) string {
	switch lang {
	case "zh_CN":
		return "cn"
	case "zh_TW":
		return "tw"
	case "en":
		return "en"
	default:
		return "cn"
	}
}

// containsScope checks if scopes contain the specified scope.
func containsScope(scopes []string, target string) bool {
	for _, scope := range scopes {
		if strings.EqualFold(scope, target) {
			return true
		}
	}
	return false
}

// coalesce returns the first non-empty string.
func coalesce(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func init() {
	// Auto-register the WeChat provider creator
	oauth.RegisterProviderCreator(providerName, func(config oauth.ProviderConfig) oauth.Provider {
		return New(config)
	})
}
