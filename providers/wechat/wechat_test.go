package wechat

import (
	"context"
	"net/url"
	"testing"

	"github.com/simp-lee/oauth"
)

func TestNew(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
		Scopes:       []string{"snsapi_login"},
		Extra: map[string]string{
			"language": "zh_CN",
		},
	}

	provider := New(config)

	if provider.Name() != "wechat" {
		t.Errorf("Name() = %s, want wechat", provider.Name())
	}

	if provider.ClientID != config.ClientID {
		t.Errorf("ClientID = %s, want %s", provider.ClientID, config.ClientID)
	}

	if provider.ClientSecret != config.ClientSecret {
		t.Errorf("ClientSecret = %s, want %s", provider.ClientSecret, config.ClientSecret)
	}

	if provider.Language != "zh_CN" {
		t.Errorf("Language = %s, want zh_CN", provider.Language)
	}

	if len(provider.Scopes) != 1 || provider.Scopes[0] != "snsapi_login" {
		t.Errorf("Scopes = %v, want [snsapi_login]", provider.Scopes)
	}
}

func TestNewWithDefaults(t *testing.T) {
	config := oauth.ProviderConfig{
		ClientID:     "test-app-id",
		ClientSecret: "test-app-secret",
	}

	provider := New(config)

	// Should default to snsapi_login scope
	if len(provider.Scopes) != 1 || provider.Scopes[0] != "snsapi_login" {
		t.Errorf("Scopes = %v, want [snsapi_login]", provider.Scopes)
	}

	// Should default to zh_CN language
	if provider.Language != "zh_CN" {
		t.Errorf("Language = %s, want zh_CN", provider.Language)
	}

	// Should use default URLs
	if provider.AuthURL != defaultAuthURL {
		t.Errorf("AuthURL = %s, want %s", provider.AuthURL, defaultAuthURL)
	}
	if provider.TokenURL != defaultTokenURL {
		t.Errorf("TokenURL = %s, want %s", provider.TokenURL, defaultTokenURL)
	}
	if provider.UserInfoURL != defaultUserInfoURL {
		t.Errorf("UserInfoURL = %s, want %s", provider.UserInfoURL, defaultUserInfoURL)
	}
}

func TestSetCallbackURL(t *testing.T) {
	provider := &Provider{}
	callbackURL := "http://localhost:8080/auth/callback/wechat"

	provider.SetCallbackURL(callbackURL)

	if provider.CallbackURL != callbackURL {
		t.Errorf("CallbackURL = %s, want %s", provider.CallbackURL, callbackURL)
	}
}

func TestBeginAuth(t *testing.T) {
	provider := &Provider{
		ClientID:    "test-app-id",
		CallbackURL: "http://localhost:8080/auth/callback/wechat",
		Scopes:      []string{"snsapi_login"},
		Language:    "zh_CN",
		AuthURL:     defaultAuthURL,
	}

	session, err := provider.BeginAuth(context.Background(), "test-state")
	if err != nil {
		t.Fatalf("BeginAuth() failed: %v", err)
	}

	if session == nil {
		t.Fatal("BeginAuth() returned nil session")
	}

	authURL, err := session.GetAuthURL()
	if err != nil {
		t.Fatalf("GetAuthURL() failed: %v", err)
	}

	// Parse URL to check parameters
	parsedURL, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("Failed to parse auth URL: %v", err)
	}

	query := parsedURL.Query()

	if query.Get("appid") != provider.ClientID {
		t.Errorf("appid = %s, want %s", query.Get("appid"), provider.ClientID)
	}

	if query.Get("redirect_uri") != provider.CallbackURL {
		t.Errorf("redirect_uri = %s, want %s", query.Get("redirect_uri"), provider.CallbackURL)
	}

	if query.Get("response_type") != "code" {
		t.Errorf("response_type = %s, want code", query.Get("response_type"))
	}

	if query.Get("scope") != "snsapi_login" {
		t.Errorf("scope = %s, want snsapi_login", query.Get("scope"))
	}

	if query.Get("state") != "test-state" {
		t.Errorf("state = %s, want test-state", query.Get("state"))
	}

	if query.Get("lang") != "cn" {
		t.Errorf("lang = %s, want cn", query.Get("lang"))
	}

	// Check for #wechat_redirect fragment
	if parsedURL.Fragment != "wechat_redirect" {
		t.Errorf("Fragment = %s, want wechat_redirect", parsedURL.Fragment)
	}
}

func TestBeginAuthWithoutCallbackURL(t *testing.T) {
	provider := &Provider{
		ClientID: "test-app-id",
		Scopes:   []string{"snsapi_login"},
		AuthURL:  defaultAuthURL,
	}

	_, err := provider.BeginAuth(context.Background(), "test-state")
	if err == nil {
		t.Error("BeginAuth() without callback URL should fail")
	}
}

func TestUnmarshalSession(t *testing.T) {
	provider := &Provider{}

	sessionData := `{
		"auth_url": "https://example.com/auth",
		"code": "test-code",
		"access_token": "test-token",
		"refresh_token": "test-refresh",
		"openid": "test-openid",
		"unionid": "test-unionid",
		"expires_at": "2023-12-25T10:00:00Z",
		"state": "test-state"
	}`

	session, err := provider.UnmarshalSession(sessionData)
	if err != nil {
		t.Fatalf("UnmarshalSession() failed: %v", err)
	}

	wechatSession, ok := session.(*Session)
	if !ok {
		t.Fatal("UnmarshalSession() returned wrong session type")
	}

	if wechatSession.AuthURL != "https://example.com/auth" {
		t.Errorf("AuthURL = %s, want https://example.com/auth", wechatSession.AuthURL)
	}

	if wechatSession.Code != "test-code" {
		t.Errorf("Code = %s, want test-code", wechatSession.Code)
	}

	if wechatSession.AccessToken != "test-token" {
		t.Errorf("AccessToken = %s, want test-token", wechatSession.AccessToken)
	}

	if wechatSession.OpenID != "test-openid" {
		t.Errorf("OpenID = %s, want test-openid", wechatSession.OpenID)
	}

	if wechatSession.State != "test-state" {
		t.Errorf("State = %s, want test-state", wechatSession.State)
	}
}

func TestHelperFunctions(t *testing.T) {
	// Test sanitizeLanguage
	tests := []struct {
		input    string
		expected string
	}{
		{"zh_cn", "zh_CN"},
		{"zh-cn", "zh_CN"},
		{"cn", "zh_CN"},
		{"chinese", "zh_CN"},
		{"zh_tw", "zh_TW"},
		{"zh-tw", "zh_TW"},
		{"tw", "zh_TW"},
		{"traditional", "zh_TW"},
		{"en", "en"},
		{"english", "en"},
		{"invalid", "zh_CN"}, // should default
		{"", "zh_CN"},        // should default
	}

	for _, test := range tests {
		result := sanitizeLanguage(test.input)
		if result != test.expected {
			t.Errorf("sanitizeLanguage(%s) = %s, want %s", test.input, result, test.expected)
		}
	}

	// Test convertLanguageForAuth
	authTests := []struct {
		input    string
		expected string
	}{
		{"zh_CN", "cn"},
		{"zh_TW", "tw"},
		{"en", "en"},
		{"invalid", "cn"}, // should default
	}

	for _, test := range authTests {
		result := convertLanguageForAuth(test.input)
		if result != test.expected {
			t.Errorf("convertLanguageForAuth(%s) = %s, want %s", test.input, result, test.expected)
		}
	}

	// Test containsScope
	scopes := []string{"snsapi_login", "snsapi_userinfo"}
	if !containsScope(scopes, "snsapi_login") {
		t.Error("containsScope should find snsapi_login")
	}
	if !containsScope(scopes, "SNSAPI_LOGIN") { // case insensitive
		t.Error("containsScope should be case insensitive")
	}
	if containsScope(scopes, "invalid_scope") {
		t.Error("containsScope should not find invalid_scope")
	}

	// Test coalesce
	result := coalesce("", "second", "third")
	if result != "second" {
		t.Errorf("coalesce('', 'second', 'third') = %s, want second", result)
	}

	result = coalesce("first", "second", "third")
	if result != "first" {
		t.Errorf("coalesce('first', 'second', 'third') = %s, want first", result)
	}

	result = coalesce("", "", "")
	if result != "" {
		t.Errorf("coalesce('', '', '') = %s, want empty string", result)
	}
}
