package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// TestGetTokenSourceWithEncryptedToken 测试 GetTokenSource 正确处理已加密的 token
func TestGetTokenSourceWithEncryptedToken(t *testing.T) {
	// 创建带加密的服务
	config := &Config{
		BaseURL:       "http://localhost:8080",
		EncryptionKey: "test-key-32-characters-minimum!",
	}

	service, err := NewService(config)
	if err != nil {
		t.Fatalf("Failed to create service: %v", err)
	}
	defer service.Close()

	// 注册一个测试 provider
	testProvider := &TestProvider{
		name: "test-provider",
		config: &oauth2.Config{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			RedirectURL:  "http://localhost:8080/auth/callback",
			Scopes:       []string{"openid", "profile"},
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://test.com/auth",
				TokenURL: "https://test.com/token",
			},
		},
	}

	err = service.RegisterProvider(testProvider)
	if err != nil {
		t.Fatalf("Failed to register provider: %v", err)
	}

	// 模拟 CompleteAuth 返回的已加密 token
	originalToken := &oauth2.Token{
		AccessToken:  "original-access-token",
		RefreshToken: "original-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Hour), // 已过期
	}

	user := &User{
		Token:    originalToken,
		Provider: "test-provider",
	}

	// 加密用户数据（模拟 CompleteAuth 的行为）
	err = user.EncryptSensitiveFields(service.tokenEncryption)
	if err != nil {
		t.Fatalf("Failed to encrypt user data: %v", err)
	}

	// 验证 token 已被加密
	if user.Token.RefreshToken == "original-refresh-token" {
		t.Fatal("Token should be encrypted")
	}

	// 模拟成功的 token 刷新 - 在创建 TokenSource 之前设置
	testProvider.mockRefreshedToken = &oauth2.Token{
		AccessToken:  "new-access-token",
		RefreshToken: "new-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}

	// 现在使用 GetTokenSource 获取 TokenSource
	// 这应该能够正确处理已加密的 token
	ctx := context.Background()
	tokenSource, err := service.GetTokenSource(ctx, "test-provider", user.Token)
	if err != nil {
		t.Fatalf("GetTokenSource failed: %v", err)
	}

	// 验证返回的是 EncryptingTokenSource
	encryptingSource, ok := tokenSource.(*EncryptingTokenSource)
	if !ok {
		t.Fatal("Expected EncryptingTokenSource when encryption is enabled")
	}

	// 获取刷新后的 token
	refreshedToken, err := encryptingSource.Token()
	if err != nil {
		t.Fatalf("Token refresh failed: %v", err)
	}

	// 验证刷新后的 token 是加密的
	if refreshedToken.AccessToken == "new-access-token" {
		t.Error("Refreshed access token should be encrypted")
	}
	if refreshedToken.RefreshToken == "new-refresh-token" {
		t.Error("Refreshed refresh token should be encrypted")
	}

	// 验证可以解密回原始值
	refreshedUser := &User{Token: refreshedToken}
	err = refreshedUser.DecryptSensitiveFields(service.tokenEncryption)
	if err != nil {
		t.Fatalf("Failed to decrypt refreshed token: %v", err)
	}

	if refreshedUser.Token.AccessToken != "new-access-token" {
		t.Errorf("Expected 'new-access-token', got '%s'", refreshedUser.Token.AccessToken)
	}
	if refreshedUser.Token.RefreshToken != "new-refresh-token" {
		t.Errorf("Expected 'new-refresh-token', got '%s'", refreshedUser.Token.RefreshToken)
	}
}

// TestProvider 用于测试的 Provider 实现
type TestProvider struct {
	name               string
	config             *oauth2.Config
	mockRefreshedToken *oauth2.Token
}

func (tp *TestProvider) Name() string {
	return tp.name
}

func (tp *TestProvider) OAuth2Config() *oauth2.Config {
	return tp.config
}

func (tp *TestProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	return tp.config.AuthCodeURL(state, opts...)
}

func (tp *TestProvider) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	return &testTokenSource{
		token:              token,
		mockRefreshedToken: tp.mockRefreshedToken,
	}
}

func (tp *TestProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	return &User{
		UserID:   "test-user-id",
		Email:    "test@example.com",
		Name:     "Test User",
		Token:    token,
		Provider: tp.name,
	}, nil
}

func (tp *TestProvider) OIDCProvider() *oidc.Provider {
	return nil
}

func (tp *TestProvider) ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error) {
	return nil, nil
}

// testTokenSource 用于测试的 TokenSource 实现
type testTokenSource struct {
	token              *oauth2.Token
	mockRefreshedToken *oauth2.Token
}

func (ts *testTokenSource) Token() (*oauth2.Token, error) {
	// 总是返回模拟的刷新后 token（如果设置了）
	if ts.mockRefreshedToken != nil {
		return ts.mockRefreshedToken, nil
	}
	return ts.token, nil
}
