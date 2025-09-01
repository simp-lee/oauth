package wechat

import (
	"context"
	"net/url"
	"testing"
	"time"
)

func TestSessionGetAuthURL(t *testing.T) {
	session := &Session{
		AuthURL: "https://example.com/auth?param=value",
		State:   "test-state",
	}

	authURL, err := session.GetAuthURL()
	if err != nil {
		t.Fatalf("GetAuthURL() failed: %v", err)
	}

	if authURL != session.AuthURL {
		t.Errorf("GetAuthURL() = %s, want %s", authURL, session.AuthURL)
	}
}

func TestSessionGetAuthURLEmpty(t *testing.T) {
	session := &Session{}

	_, err := session.GetAuthURL()
	if err == nil {
		t.Error("GetAuthURL() with empty AuthURL should fail")
	}
}

func TestSessionAuthorize(t *testing.T) {
	session := &Session{
		State: "test-state",
	}

	// Mock provider - we can't easily test the full HTTP flow in unit tests
	// so we'll test the parameter validation logic
	provider := &Provider{
		ClientID:     "test-id",
		ClientSecret: "test-secret",
		TokenURL:     "https://api.weixin.qq.com/sns/oauth2/access_token",
	}

	// Test missing code
	params := url.Values{}
	params.Set("state", "test-state")

	_, err := session.Authorize(context.Background(), provider, params)
	if err == nil {
		t.Error("Authorize() without code should fail")
	}

	// Test state mismatch
	params.Set("code", "test-code")
	params.Set("state", "wrong-state")

	_, err = session.Authorize(context.Background(), provider, params)
	if err == nil {
		t.Error("Authorize() with wrong state should fail")
	}

	// Test WeChat error parameters
	params = url.Values{}
	params.Set("errcode", "40013")
	params.Set("errmsg", "invalid appid")

	_, err = session.Authorize(context.Background(), provider, params)
	if err == nil {
		t.Error("Authorize() with error parameters should fail")
	}
}

func TestSessionMarshal(t *testing.T) {
	expiresAt := time.Date(2023, 12, 25, 10, 0, 0, 0, time.UTC)

	session := &Session{
		AuthURL:      "https://example.com/auth",
		Code:         "test-code",
		AccessToken:  "test-token",
		RefreshToken: "test-refresh",
		OpenID:       "test-openid",
		UnionID:      "test-unionid",
		ExpiresAt:    expiresAt,
		State:        "test-state",
	}

	marshaled := session.Marshal()
	if marshaled == "" {
		t.Error("Marshal() returned empty string")
	}

	// Should be valid JSON
	provider := &Provider{}
	unmarshaledSession, err := provider.UnmarshalSession(marshaled)
	if err != nil {
		t.Fatalf("Failed to unmarshal session: %v", err)
	}

	wechatSession, ok := unmarshaledSession.(*Session)
	if !ok {
		t.Fatal("Unmarshaled session is not WeChat session")
	}

	// Compare fields
	if wechatSession.AuthURL != session.AuthURL {
		t.Errorf("Unmarshaled AuthURL = %s, want %s", wechatSession.AuthURL, session.AuthURL)
	}
	if wechatSession.Code != session.Code {
		t.Errorf("Unmarshaled Code = %s, want %s", wechatSession.Code, session.Code)
	}
	if wechatSession.AccessToken != session.AccessToken {
		t.Errorf("Unmarshaled AccessToken = %s, want %s", wechatSession.AccessToken, session.AccessToken)
	}
	if wechatSession.RefreshToken != session.RefreshToken {
		t.Errorf("Unmarshaled RefreshToken = %s, want %s", wechatSession.RefreshToken, session.RefreshToken)
	}
	if wechatSession.OpenID != session.OpenID {
		t.Errorf("Unmarshaled OpenID = %s, want %s", wechatSession.OpenID, session.OpenID)
	}
	if wechatSession.UnionID != session.UnionID {
		t.Errorf("Unmarshaled UnionID = %s, want %s", wechatSession.UnionID, session.UnionID)
	}
	if wechatSession.State != session.State {
		t.Errorf("Unmarshaled State = %s, want %s", wechatSession.State, session.State)
	}

	// Time comparison (allowing for small differences due to JSON serialization)
	timeDiff := wechatSession.ExpiresAt.Sub(session.ExpiresAt)
	if timeDiff > time.Second || timeDiff < -time.Second {
		t.Errorf("Unmarshaled ExpiresAt = %v, want %v", wechatSession.ExpiresAt, session.ExpiresAt)
	}
}

func TestSessionMarshalEmpty(t *testing.T) {
	session := &Session{}

	marshaled := session.Marshal()
	if marshaled == "" {
		t.Error("Marshal() of empty session returned empty string")
	}

	// Should still be valid JSON
	provider := &Provider{}
	_, err := provider.UnmarshalSession(marshaled)
	if err != nil {
		t.Fatalf("Failed to unmarshal empty session: %v", err)
	}
}
