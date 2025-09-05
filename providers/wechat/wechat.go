// Package wechat implements WeChat Open Platform OAuth 2.0 provider.
// It supports WeChat QR code login for web applications using the snsapi_login scope.
package wechat

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/simp-lee/oauth"
	"golang.org/x/oauth2"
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
	*oauth.BaseProvider
	language   string       // userinfo language: zh_CN, zh_TW, en
	httpClient *http.Client // custom HTTP client for non-standard requests
}

// New creates a new WeChat OAuth provider.
func New(config oauth.ProviderConfig) (*Provider, error) {
	// Sanitize language setting
	language := sanitizeLanguage(config.Extra["language"])

	// For WeChat QR Connect, scope must be exactly snsapi_login
	scopes := config.Scopes
	if len(scopes) == 0 || !containsScope(scopes, "snsapi_login") {
		scopes = []string{"snsapi_login"}
	}

	// Create OAuth2 config for WeChat
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  coalesce(config.AuthURL, defaultAuthURL),
			TokenURL: coalesce(config.TokenURL, defaultTokenURL),
		},
		Scopes:      scopes,
		RedirectURL: config.RedirectURL,
	}

	// Create base provider
	baseProvider := oauth.NewProvider(providerName, oauth2Config)

	// Create HTTP client with default timeout
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	return &Provider{
		BaseProvider: baseProvider,
		language:     language,
		httpClient:   httpClient,
	}, nil
}

// SetHTTPClient allows setting a custom HTTP client for WeChat-specific requests
func (p *Provider) SetHTTPClient(client *http.Client) {
	if client != nil {
		p.httpClient = client
	}
}

// FetchUser retrieves user information from WeChat
func (p *Provider) FetchUser(ctx context.Context, token *oauth2.Token) (*oauth.User, error) {
	// Ensure TokenType is set for WeChat tokens (they don't return token_type)
	if token.TokenType == "" {
		token.TokenType = "Bearer"
	}

	// WeChat access token format: "access_token={token}"
	openid := extractOpenIDFromToken(token)
	if openid == "" {
		return nil, fmt.Errorf("no openid found in token")
	}

	// Build userinfo request URL
	client := p.httpClient
	userInfoURL := fmt.Sprintf("%s?access_token=%s&openid=%s&lang=%s",
		defaultUserInfoURL, token.AccessToken, openid, p.language)

	resp, err := client.Get(userInfoURL)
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
		Provider:  providerName,
		UserID:    wechatUser.OpenID,
		Name:      wechatUser.Nickname,
		NickName:  wechatUser.Nickname,
		AvatarURL: wechatUser.HeadImgURL,
		Location:  location,
		Token:     token,
		RawData:   make(map[string]any),
	}

	// Store raw data
	if err := json.Unmarshal(body, &user.RawData); err == nil {
		// Successfully stored raw data
	}

	// Add unionid if available
	if wechatUser.UnionID != "" {
		user.RawData["unionid"] = wechatUser.UnionID
	}

	return user, nil
}

// RefreshToken refreshes a WeChat access token
func (p *Provider) RefreshToken(ctx context.Context, token *oauth2.Token) (*oauth2.Token, error) {
	if token.RefreshToken == "" {
		return nil, oauth.ErrNoRefreshToken
	}

	// WeChat refresh token request
	client := p.httpClient
	refreshURL := fmt.Sprintf("%s?appid=%s&grant_type=refresh_token&refresh_token=%s",
		defaultRefreshURL, p.OAuth2Config().ClientID, token.RefreshToken)

	resp, err := client.Get(refreshURL)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to refresh token: %s", resp.Status)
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

	if err := json.NewDecoder(resp.Body).Decode(&refreshResp); err != nil {
		return nil, fmt.Errorf("failed to decode refresh response: %w", err)
	}

	if refreshResp.ErrCode != 0 {
		return nil, fmt.Errorf("wechat refresh error: %d - %s", refreshResp.ErrCode, refreshResp.ErrMsg)
	}

	// Create new token
	newToken := &oauth2.Token{
		AccessToken:  refreshResp.AccessToken,
		RefreshToken: refreshResp.RefreshToken,
		TokenType:    "Bearer",
	}

	// Set expiration
	if refreshResp.ExpiresIn > 0 {
		newToken.Expiry = time.Now().Add(time.Duration(refreshResp.ExpiresIn) * time.Second)
	}

	// Preserve openid in token extras
	if refreshResp.OpenID != "" {
		newToken = newToken.WithExtra(map[string]interface{}{
			"openid": refreshResp.OpenID,
		})
	}

	return newToken, nil
}

// Helper functions

// sanitizeLanguage ensures a valid language setting for WeChat API
func sanitizeLanguage(lang string) string {
	switch strings.ToLower(lang) {
	case "zh_cn", "zh-cn", "cn":
		return "zh_CN"
	case "zh_tw", "zh-tw", "tw":
		return "zh_TW"
	case "en", "en_us", "en-us":
		return "en"
	default:
		return "zh_CN" // default to simplified Chinese
	}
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

// coalesce returns the first non-empty string
func coalesce(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// extractOpenIDFromToken extracts openid from OAuth2 token
func extractOpenIDFromToken(token *oauth2.Token) string {
	if token == nil {
		return ""
	}

	// Check in token's Extra fields
	if openid := token.Extra("openid"); openid != nil {
		if str, ok := openid.(string); ok {
			return str
		}
	}

	return ""
}

// buildLocation builds a location string from country, province, and city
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
