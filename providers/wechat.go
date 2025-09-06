package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"

	oauth "github.com/simp-lee/oauth"
)

// WeChatProvider implements OAuth2 authentication for WeChat Authorization
//
// This provider supports two WeChat authorization types:
//
// 1. WeChat Service Account Web Authorization (微信服务号网页授权):
//   - Used in WeChat built-in browser
//   - AuthURL: https://open.weixin.qq.com/connect/oauth2/authorize
//   - Scopes: snsapi_base, snsapi_userinfo
//   - AppID: Service Account AppID
//
// 2. WeChat Open Platform Website Authorization (微信开放平台网站授权):
//   - Used for PC websites with QR code login
//   - AuthURL: https://open.weixin.qq.com/connect/qrconnect
//   - Scope: snsapi_login
//   - AppID: Open Platform AppID
//
// Use the appropriate constructor:
// - NewWeChatH5Provider() for service account web authorization
// - NewWeChatWebProvider() for open platform website authorization
//
// Reference:
// - H5: https://developers.weixin.qq.com/doc/offiaccount/OA_Web_Apps/Wechat_webpage_authorization.html
// - Web: https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html
type WeChatProvider struct {
	*oauth.BaseProvider
	language string
	authType string // "h5" for service account, "web" for open platform
}

// NewWeChatH5Provider creates a WeChat provider for Service Account Web Authorization
// Use this for webpages opened within WeChat built-in browser
//
// Minimal usage - only ClientID and ClientSecret required:
//
//	provider, err := NewWeChatH5Provider(ctx, oauth.ProviderConfig{
//	    ClientID:     "your-service-account-appid",
//	    ClientSecret: "your-service-account-secret",
//	    RedirectURL:  "https://yoursite.com/callback",
//	})
//
// Advanced usage - custom scopes:
//
//	config.Scopes = []string{"snsapi_base"}  // silent auth, openid only
//	config.Scopes = []string{"snsapi_userinfo"}  // user confirm, full profile (default)
func NewWeChatH5Provider(ctx context.Context, config oauth.ProviderConfig) (*WeChatProvider, error) {
	// Override URLs for H5 authorization
	config.AuthURL = "https://open.weixin.qq.com/connect/oauth2/authorize"
	config.TokenURL = "https://api.weixin.qq.com/sns/oauth2/access_token"

	// Auto-set optimal default scope if not provided
	if len(config.Scopes) == 0 {
		config.Scopes = []string{"snsapi_userinfo"} // Default to full user info
	}

	provider, err := newWeChatProvider(ctx, config, "h5")
	return provider, err
}

// NewWeChatWebProvider creates a WeChat provider for Open Platform Website Authorization
// Use this for PC websites with QR code scan login
//
// Minimal usage - only ClientID and ClientSecret required:
//
//	provider, err := NewWeChatWebProvider(ctx, oauth.ProviderConfig{
//	    ClientID:     "your-open-platform-appid",
//	    ClientSecret: "your-open-platform-secret",
//	    RedirectURL:  "https://yoursite.com/callback",
//	})
//
// Note: Web authorization only supports "snsapi_login" scope (auto-set as default)
func NewWeChatWebProvider(ctx context.Context, config oauth.ProviderConfig) (*WeChatProvider, error) {
	// Override URLs for Web authorization
	config.AuthURL = "https://open.weixin.qq.com/connect/qrconnect"
	config.TokenURL = "https://api.weixin.qq.com/sns/oauth2/access_token"

	// Auto-set the only supported scope for Web authorization
	config.Scopes = []string{"snsapi_login"} // Always override for Web

	provider, err := newWeChatProvider(ctx, config, "web")
	return provider, err
}

// newWeChatProvider is the internal constructor for WeChat providers
func newWeChatProvider(ctx context.Context, config oauth.ProviderConfig, authType string) (*WeChatProvider, error) {
	// Sanitize language setting
	language := sanitizeLanguage(config.Extra["language"])

	// Validate and set default scopes based on auth type
	scopes := config.Scopes
	if len(scopes) == 0 {
		if authType == "web" {
			scopes = []string{"snsapi_login"}
		} else {
			// Default to H5 scopes
			scopes = []string{"snsapi_userinfo"}
		}
	} else {
		// Validate scopes for auth type
		if authType == "web" {
			if !containsScope(scopes, "snsapi_login") {
				scopes = append(scopes, "snsapi_login")
			}
		} else {
			// H5 validation
			if !containsScope(scopes, "snsapi_userinfo") && !containsScope(scopes, "snsapi_base") {
				scopes = append(scopes, "snsapi_userinfo")
			}
		}
	}

	// Create OAuth2 config for WeChat
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  coalesceURL(config.AuthURL, "https://open.weixin.qq.com/connect/oauth2/authorize"),
			TokenURL: coalesceURL(config.TokenURL, "https://api.weixin.qq.com/sns/oauth2/access_token"),
		},
		Scopes:      scopes,
		RedirectURL: config.RedirectURL,
	}

	// Use instance name from config, auto-generate if not provided
	instanceName := config.Name
	if instanceName == "" {
		// Auto-generate provider name based on auth type
		if authType == "web" {
			instanceName = "wechat-web"
		} else {
			instanceName = "wechat-h5"
		}
	}

	baseProvider := oauth.NewProvider(instanceName, oauth2Config)

	return &WeChatProvider{
		BaseProvider: baseProvider,
		language:     language,
		authType:     authType,
	}, nil
}

// FetchUser retrieves user information from WeChat
func (p *WeChatProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*oauth.User, error) {
	// Ensure TokenType is set for WeChat tokens
	if token.TokenType == "" {
		token.TokenType = "Bearer"
	}

	// Extract openid from token
	openid := extractOpenID(token)
	if openid == "" {
		return nil, fmt.Errorf("no openid found in token")
	}

	// Build userinfo request URL
	userInfoURL := fmt.Sprintf("https://api.weixin.qq.com/sns/userinfo?access_token=%s&openid=%s&lang=%s",
		token.AccessToken, openid, p.language)

	// Get HTTP client from context or use default
	httpClient := getHTTPClientFromContext(ctx)

	resp, err := httpClient.Get(userInfoURL)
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

	var wechatUser struct {
		OpenID     string `json:"openid"`
		Nickname   string `json:"nickname"`
		Sex        int    `json:"sex"`
		Province   string `json:"province"`
		City       string `json:"city"`
		Country    string `json:"country"`
		HeadImgURL string `json:"headimgurl"`
		UnionID    string `json:"unionid,omitempty"`
		ErrCode    int    `json:"errcode,omitempty"`
		ErrMsg     string `json:"errmsg,omitempty"`
	}

	if err := json.Unmarshal(body, &wechatUser); err != nil {
		return nil, fmt.Errorf("failed to unmarshal user info: %w", err)
	}

	// Check for WeChat API errors
	if wechatUser.ErrCode != 0 {
		return nil, fmt.Errorf("wechat api error: %d - %s", wechatUser.ErrCode, wechatUser.ErrMsg)
	}

	// Build location string
	location := buildLocation(wechatUser.Country, wechatUser.Province, wechatUser.City)

	user := &oauth.User{
		UserID:    wechatUser.OpenID,
		Name:      wechatUser.Nickname,
		NickName:  wechatUser.Nickname,
		AvatarURL: wechatUser.HeadImgURL,
		Location:  location,
		Token:     token,
		RawData:   make(map[string]any),
	}

	// Store raw data (ignore errors as this is for debugging only)
	if err := json.Unmarshal(body, &user.RawData); err != nil {
		// Raw data unmarshaling is optional, just initialize empty map
		user.RawData = make(map[string]any)
	}

	// Add unionid if available
	if wechatUser.UnionID != "" {
		user.RawData["unionid"] = wechatUser.UnionID
	}

	return user, nil
}

// Helper functions

func sanitizeLanguage(lang string) string {
	switch strings.ToLower(lang) {
	case "zh_cn", "zh-cn", "cn":
		return "zh_CN"
	case "zh_tw", "zh-tw", "tw":
		return "zh_TW"
	case "en", "en_us", "en-us":
		return "en"
	default:
		return "zh_CN"
	}
}

func extractOpenID(token *oauth2.Token) string {
	if token == nil {
		return ""
	}

	if openid := token.Extra("openid"); openid != nil {
		if str, ok := openid.(string); ok {
			return str
		}
	}

	return ""
}

func buildLocation(country, province, city string) string {
	parts := make([]string, 0, 3)

	if strings.TrimSpace(country) != "" {
		parts = append(parts, strings.TrimSpace(country))
	}
	if strings.TrimSpace(province) != "" {
		parts = append(parts, strings.TrimSpace(province))
	}
	if strings.TrimSpace(city) != "" {
		parts = append(parts, strings.TrimSpace(city))
	}

	return strings.Join(parts, ", ")
}

// containsScope checks if a scope is present in the scopes slice
func containsScope(scopes []string, target string) bool {
	for _, scope := range scopes {
		if scope == target {
			return true
		}
	}
	return false
}

// coalesceURL returns the first non-empty string
func coalesceURL(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// getHTTPClientFromContext gets HTTP client from context, falling back to a default client
func getHTTPClientFromContext(ctx context.Context) *http.Client {
	if ctx != nil {
		if client, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && client != nil {
			return client
		}
	}
	// Default fallback client
	return &http.Client{
		Timeout: 30 * time.Second,
	}
}

// WeChatTokenSource implements a custom TokenSource for WeChat's specific refresh endpoint
type WeChatTokenSource struct {
	ctx          context.Context
	config       *oauth2.Config
	token        *oauth2.Token
	refreshToken string
}

// Token returns a valid token, refreshing if necessary
func (ts *WeChatTokenSource) Token() (*oauth2.Token, error) {
	// If token is valid and not expiring soon, return it
	if ts.token != nil && ts.token.Valid() && time.Until(ts.token.Expiry) > time.Minute {
		return ts.token, nil
	}

	// If we have a refresh token, use WeChat's refresh endpoint
	if ts.refreshToken != "" {
		refreshedToken, err := ts.refreshWeChatToken()
		if err != nil {
			return nil, fmt.Errorf("failed to refresh WeChat token: %w", err)
		}
		ts.token = refreshedToken
		return refreshedToken, nil
	}

	// No refresh token available
	return nil, fmt.Errorf("token expired and no refresh token available")
}

// refreshWeChatToken uses WeChat's specific refresh token endpoint
func (ts *WeChatTokenSource) refreshWeChatToken() (*oauth2.Token, error) {
	// WeChat's refresh token endpoint
	refreshURL := fmt.Sprintf("https://api.weixin.qq.com/sns/oauth2/refresh_token?appid=%s&grant_type=refresh_token&refresh_token=%s",
		ts.config.ClientID, ts.refreshToken)

	// Get HTTP client from context
	httpClient := getHTTPClientFromContext(ts.ctx)

	resp, err := httpClient.Get(refreshURL)
	if err != nil {
		return nil, fmt.Errorf("failed to call refresh endpoint: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("refresh request failed with status: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read refresh response: %w", err)
	}

	var refreshResp struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		OpenID       string `json:"openid"`
		Scope        string `json:"scope"`
		ErrCode      int    `json:"errcode,omitempty"`
		ErrMsg       string `json:"errmsg,omitempty"`
	}

	if err := json.Unmarshal(body, &refreshResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal refresh response: %w", err)
	}

	// Check for WeChat API errors
	if refreshResp.ErrCode != 0 {
		return nil, fmt.Errorf("wechat refresh api error: %d - %s", refreshResp.ErrCode, refreshResp.ErrMsg)
	}

	// Create new token
	newToken := &oauth2.Token{
		AccessToken:  refreshResp.AccessToken,
		RefreshToken: refreshResp.RefreshToken,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Duration(refreshResp.ExpiresIn) * time.Second),
	}

	// Preserve the openid in the token extra
	newToken = newToken.WithExtra(map[string]interface{}{
		"openid": refreshResp.OpenID,
	})

	// Update our internal refresh token for next time
	ts.refreshToken = refreshResp.RefreshToken

	return newToken, nil
}

// TokenSource returns a custom TokenSource for WeChat that handles the specific refresh endpoint
func (p *WeChatProvider) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	refreshToken := ""
	if token != nil {
		refreshToken = token.RefreshToken
	}

	return &WeChatTokenSource{
		ctx:          ctx,
		config:       p.OAuth2Config(),
		token:        token,
		refreshToken: refreshToken,
	}
}
