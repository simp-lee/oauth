package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	oauth "github.com/simp-lee/oauth"
)

// IMPORTANT SECURITY NOTES:
//
// 1. AppSecret and access_token are highly sensitive and must be stored server-side only
// 2. Never expose AppSecret or access_token to client-side code
// 3. All token exchange and user info requests should be made from your backend server
// 4. Use HTTPS for redirect_uri to ensure authorization code security
// 5. Validate state parameter to prevent CSRF attacks
//
// WeChat API Limitations (as of 2021):
// - User gender and location information may be restricted or removed
// - snsapi_userinfo scope requires user confirmation (except for followed users in some cases)
// - Authorization domains must be pre-configured in WeChat backend

// WeChatProvider implements OAuth2 authentication for WeChat Authorization
//
// This provider supports two WeChat authorization types:
//
// 1. WeChat Official Account Web Authorization (微信公众号网页授权):
//   - Used for webpages opened in WeChat built-in browser
//   - AuthURL: https://open.weixin.qq.com/connect/oauth2/authorize
//   - Scopes: snsapi_base, snsapi_userinfo
//   - AppID: Official Account AppID (服务号AppID)
//   - Only works for verified service accounts (已认证的服务号)
//
// 2. WeChat Open Platform Website Authorization (微信开放平台网站授权):
//   - Used for PC websites with QR code login
//   - AuthURL: https://open.weixin.qq.com/connect/qrconnect
//   - Scope: snsapi_login (only supported scope)
//   - AppID: Open Platform Website App AppID (开放平台网站应用AppID)
//   - Requires approved website application on open.weixin.qq.com
//
// Use the appropriate factory call:
// - CreateProvider(..., Type: "wechat-h5") for official account web authorization
// - CreateProvider(..., Type: "wechat-web") for open platform website authorization
//
// Reference:
// - H5: https://developers.weixin.qq.com/doc/oplatform/developers/dev/auth/h5.html
// - Web: https://developers.weixin.qq.com/doc/oplatform/developers/dev/auth/web.html
type WeChatProvider struct {
	*oauth.BaseProvider
	language string
	authType string // "h5" for service account, "web" for open platform
}

// newWeChatH5Provider creates a WeChat provider for Official Account Web Authorization
// Use this for webpages opened within WeChat built-in browser
// Requires a verified WeChat Official Account (已认证的微信服务号)
//
// Minimal usage - only ClientID and ClientSecret required:
//
//	provider, err := newWeChatH5Provider(ctx, oauth.ProviderConfig{
//	    ClientID:     "your-official-account-appid",
//	    ClientSecret: "your-official-account-secret",
//	    RedirectURL:  "https://yoursite.com/callback",
//	})
//
// Advanced usage - custom scopes:
//
//	config.Scopes = []string{"snsapi_base"}  // silent auth, openid only
//	config.Scopes = []string{"snsapi_userinfo"}  // user confirm, full profile (default)
func newWeChatH5Provider(_ context.Context, config oauth.ProviderConfig) (*WeChatProvider, error) {
	// Override URLs for H5 authorization
	config.AuthURL = "https://open.weixin.qq.com/connect/oauth2/authorize"
	config.TokenURL = "https://api.weixin.qq.com/sns/oauth2/access_token"

	// Auto-set optimal default scope if not provided
	if len(config.Scopes) == 0 {
		config.Scopes = []string{"snsapi_userinfo"} // Default to full user info
	}

	provider, err := newWeChatProvider(config, "h5")
	return provider, err
}

// newWeChatWebProvider creates a WeChat provider for Open Platform Website Authorization
// Use this for PC websites with QR code scan login
// Requires an approved Website Application on WeChat Open Platform (微信开放平台已审核通过的网站应用)
//
// Minimal usage - only ClientID and ClientSecret required:
//
//	provider, err := newWeChatWebProvider(ctx, oauth.ProviderConfig{
//	    ClientID:     "your-open-platform-website-appid",
//	    ClientSecret: "your-open-platform-website-secret",
//	    RedirectURL:  "https://yoursite.com/callback",
//	})
//
// Note: Web authorization only supports "snsapi_login" scope (auto-set as default)
func newWeChatWebProvider(_ context.Context, config oauth.ProviderConfig) (*WeChatProvider, error) {
	// Override URLs for Web authorization
	config.AuthURL = "https://open.weixin.qq.com/connect/qrconnect"
	config.TokenURL = "https://api.weixin.qq.com/sns/oauth2/access_token"

	// Auto-set the only supported scope for Web authorization
	config.Scopes = []string{"snsapi_login"} // Always override for Web

	provider, err := newWeChatProvider(config, "web")
	return provider, err
}

// newWeChatProvider is the internal constructor for WeChat providers
func newWeChatProvider(config oauth.ProviderConfig, authType string) (*WeChatProvider, error) {
	// Validate required fields
	if config.ClientID == "" {
		return nil, fmt.Errorf("oauth wechat: client_id is required for WeChat provider")
	}
	if config.ClientSecret == "" {
		return nil, fmt.Errorf("oauth wechat: client_secret is required for WeChat provider")
	}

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
			// Web authorization only supports snsapi_login
			validWebScopes := []string{"snsapi_login"}
			for _, scope := range scopes {
				if !slices.Contains(validWebScopes, scope) {
					return nil, fmt.Errorf("oauth wechat: invalid scope '%s' for web authorization, only 'snsapi_login' is supported", scope)
				}
			}
		} else {
			// H5 authorization supports snsapi_base and snsapi_userinfo
			validH5Scopes := []string{"snsapi_base", "snsapi_userinfo"}
			for _, scope := range scopes {
				if !slices.Contains(validH5Scopes, scope) {
					return nil, fmt.Errorf("oauth wechat: invalid scope '%s' for H5 authorization, only 'snsapi_base' and 'snsapi_userinfo' are supported", scope)
				}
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

// AuthCodeURL generates the URL for the authorization request
// This method ensures the required "#wechat_redirect" suffix is added for WeChat authorization
func (p *WeChatProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	// Get the base auth URL from oauth2 config
	baseURL := p.OAuth2Config().AuthCodeURL(state, opts...)

	// WeChat requires the "#wechat_redirect" fragment for proper authorization
	// This is required by WeChat's authorization system regardless of auth type
	if !strings.Contains(baseURL, "#wechat_redirect") {
		baseURL += "#wechat_redirect"
	}

	return baseURL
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
		return nil, fmt.Errorf("oauth wechat: no openid found in token")
	}

	// For snsapi_base scope, we can only return basic info with openid
	// Check token scope to determine available information
	scope := ""
	if scopeVal := token.Extra("scope"); scopeVal != nil {
		if str, ok := scopeVal.(string); ok {
			scope = str
		}
	}

	// If scope is snsapi_base, we can only return openid
	if scope == "snsapi_base" {
		user := &oauth.User{
			UserID:  openid,
			Token:   token,
			RawData: make(map[string]any),
		}
		// Store available token info
		user.RawData["openid"] = openid
		user.RawData["scope"] = scope
		return user, nil
	}

	// For snsapi_userinfo or snsapi_login, we can fetch full user info
	// Build userinfo request URL
	userInfoURL := fmt.Sprintf("https://api.weixin.qq.com/sns/userinfo?access_token=%s&openid=%s&lang=%s",
		token.AccessToken, openid, p.language)

	// Create HTTP request with context (following go-oidc pattern)
	req, err := http.NewRequest("GET", userInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to create userinfo request: %w", err)
	}

	// Use context-aware HTTP request (similar to go-oidc's doRequest function)
	resp, err := doRequest(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to get user info: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth wechat: failed to get user info: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to read response: %w", err)
	}

	var wechatUser struct {
		OpenID     string   `json:"openid"`
		Nickname   string   `json:"nickname"`
		Sex        int      `json:"sex"`
		Province   string   `json:"province"`
		City       string   `json:"city"`
		Country    string   `json:"country"`
		HeadImgURL string   `json:"headimgurl"`
		UnionID    string   `json:"unionid,omitempty"`
		Privilege  []string `json:"privilege,omitempty"`
		ErrCode    int      `json:"errcode,omitempty"`
		ErrMsg     string   `json:"errmsg,omitempty"`
	}

	if err := json.Unmarshal(body, &wechatUser); err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to unmarshal user info: %w", err)
	}

	// Check for WeChat API errors
	if wechatUser.ErrCode != 0 {
		return nil, fmt.Errorf("oauth wechat: api error: %d - %s", wechatUser.ErrCode, wechatUser.ErrMsg)
	}

	// Build location string (note: according to 2021 announcement, sex and location info may be restricted)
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

	// Add privilege info if available
	if len(wechatUser.Privilege) > 0 {
		user.RawData["privilege"] = wechatUser.Privilege
	}

	return user, nil
}

// Helper functions

// sanitizeLanguage normalizes language codes according to WeChat API requirements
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

// extractOpenID extracts the openid from the OAuth2 token's extra data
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

// buildLocation constructs a location string from country, province, and city
// Note: According to WeChat's 2021 announcement, location and gender info may be restricted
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

// coalesceURL returns the first non-empty string
func coalesceURL(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// doRequest performs HTTP requests with context awareness, following go-oidc pattern
// This combines getting HTTP client from context and setting request context in one function
func doRequest(ctx context.Context, req *http.Request) (*http.Response, error) {
	client := getHTTPClientFromContext(ctx)
	return client.Do(req.WithContext(ctx))
}

// getHTTPClientFromContext gets HTTP client from context, falling back to a default client
// This follows the same pattern as go-oidc library for context-aware HTTP requests
func getHTTPClientFromContext(ctx context.Context) *http.Client {
	if ctx != nil {
		if client, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && client != nil {
			return client
		}
	}
	// Default fallback client with reasonable timeout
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

	// 并发保护
	mu    sync.RWMutex       // 保护 token 和 refreshToken 字段
	group singleflight.Group // 防止重复刷新

	// 可选的测试端点覆盖
	refreshEndpoint string // 如果非空，使用此端点而不是默认的微信 API
}

// Token returns a valid token, refreshing if necessary
// This method is safe for concurrent use by multiple goroutines
func (ts *WeChatTokenSource) Token() (*oauth2.Token, error) {
	// 首先使用读锁检查当前 token 是否有效
	ts.mu.RLock()
	if ts.token != nil && ts.token.Valid() && time.Until(ts.token.Expiry) > time.Minute {
		token := ts.token
		ts.mu.RUnlock()
		return token, nil
	}
	refreshToken := ts.refreshToken
	ts.mu.RUnlock()

	// 如果 token 无效或即将过期，需要刷新
	if refreshToken == "" {
		return nil, fmt.Errorf("oauth wechat: token expired and no refresh token available")
	}

	// 使用 singleflight 确保同时只有一个刷新操作
	result, err, shared := ts.group.Do("refresh", func() (interface{}, error) {
		return ts.doRefreshToken()
	})

	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to refresh token: %w", err)
	}

	token := result.(*oauth2.Token)

	// 如果这个结果是共享的（即其他 goroutine 已经刷新了），我们仍然需要更新本地状态
	if shared {
		ts.mu.Lock()
		ts.token = token
		// 更新 refreshToken 如果新 token 中有的话
		if token.RefreshToken != "" {
			ts.refreshToken = token.RefreshToken
		}
		ts.mu.Unlock()
	}

	return token, nil
}

// doRefreshToken is the internal method to perform the actual token refresh operation (called by singleflight)
func (ts *WeChatTokenSource) doRefreshToken() (*oauth2.Token, error) {
	ts.mu.RLock()
	if ts.token != nil && ts.token.Valid() && time.Until(ts.token.Expiry) > time.Minute {
		token := ts.token
		ts.mu.RUnlock()
		return token, nil
	}
	refreshToken := ts.refreshToken
	ts.mu.RUnlock()

	if refreshToken == "" {
		return nil, fmt.Errorf("oauth wechat: no refresh token available")
	}

	refreshedToken, err := ts.refreshWeChatToken(refreshToken, ts.token)
	if err != nil {
		return nil, err
	}

	ts.mu.Lock()
	ts.token = refreshedToken
	if refreshedToken.RefreshToken != "" {
		ts.refreshToken = refreshedToken.RefreshToken
	}
	ts.mu.Unlock()

	return refreshedToken, nil
}

// refreshWeChatToken uses WeChat's specific refresh token endpoint with context timeout control
func (ts *WeChatTokenSource) refreshWeChatToken(refreshToken string, currentToken *oauth2.Token) (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(ts.ctx, 30*time.Second)
	defer cancel()

	// Choose endpoint: test endpoint if set, otherwise use WeChat's default
	var refreshURL string
	if ts.refreshEndpoint != "" {
		// Test mode: use configured endpoint
		refreshURL = fmt.Sprintf("%s?appid=%s&grant_type=refresh_token&refresh_token=%s",
			ts.refreshEndpoint, ts.config.ClientID, refreshToken)
	} else {
		// Production mode: use WeChat's official endpoint
		refreshURL = fmt.Sprintf("https://api.weixin.qq.com/sns/oauth2/refresh_token?appid=%s&grant_type=refresh_token&refresh_token=%s",
			ts.config.ClientID, refreshToken)
	}

	// Create HTTP request with context (following go-oidc pattern)
	req, err := http.NewRequest("GET", refreshURL, nil)
	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to create refresh request: %w", err)
	}

	// Use context-aware HTTP request with explicit timeout control
	resp, err := doRequest(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to call refresh endpoint: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth wechat: refresh request failed with status: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("oauth wechat: failed to read refresh response: %w", err)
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
		return nil, fmt.Errorf("oauth wechat: failed to unmarshal refresh response: %w", err)
	}

	// Check for WeChat API errors
	if refreshResp.ErrCode != 0 {
		return nil, fmt.Errorf("oauth wechat: refresh api error: %d - %s", refreshResp.ErrCode, refreshResp.ErrMsg)
	}

	// Create new token
	newToken := &oauth2.Token{
		AccessToken:  refreshResp.AccessToken,
		RefreshToken: refreshResp.RefreshToken,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Duration(refreshResp.ExpiresIn) * time.Second),
	}

	// Preserve important fields from the original token's extra
	extraFields := map[string]interface{}{
		"openid": refreshResp.OpenID,
	}

	// Preserve scope from original token if present and response scope is empty
	if currentToken != nil {
		if originalScope := currentToken.Extra("scope"); originalScope != nil && refreshResp.Scope == "" {
			extraFields["scope"] = originalScope
		} else if refreshResp.Scope != "" {
			extraFields["scope"] = refreshResp.Scope
		}

		// Preserve other important fields like unionid if they exist
		if originalUnionid := currentToken.Extra("unionid"); originalUnionid != nil {
			extraFields["unionid"] = originalUnionid
		}
	} else if refreshResp.Scope != "" {
		extraFields["scope"] = refreshResp.Scope
	}

	newToken = newToken.WithExtra(extraFields)

	// 注意：不在这里直接修改 ts.refreshToken，让调用者处理
	// 如果 refreshResp.RefreshToken 为空，调用者应该保持原有的 refreshToken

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
