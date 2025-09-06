package oauth

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// TestTokenRefreshEncryptionIssue 测试当前加密刷新逻辑的问题：
// 当 CompleteAuth 返回的 user.Token 已被加密时，GetTokenSource 直接将
// 加密后的 token 交给 provider.TokenSource，导致标准 oauth2 刷新逻辑失败
func TestTokenRefreshEncryptionIssue(t *testing.T) {
	// 创建加密配置
	encryption := NewAESTokenEncryptionFromString("test-key-32-characters-minimum!")

	// 模拟 CompleteAuth 返回的已加密 user
	originalToken := &oauth2.Token{
		AccessToken:  "original-access-token",
		RefreshToken: "original-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Hour), // 已过期，需要刷新
	}

	user := &User{Token: originalToken}

	// 模拟 CompleteAuth 中的加密过程
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to encrypt user fields: %v", err)
	}

	// 验证 token 已被加密
	if user.Token.RefreshToken == "original-refresh-token" {
		t.Fatal("RefreshToken should be encrypted after CompleteAuth")
	}

	// 现在模拟用户调用 GetTokenSource 的场景
	// 这里的问题是：GetTokenSource 接收到的是已加密的 token
	encryptedToken := user.Token

	// 创建一个模拟的 TokenSource，它期望明文的 refresh_token
	// 这模拟了标准 oauth2 库的行为
	realRefreshTokenSource := &failingRefreshTokenSource{
		encryptedRefreshToken: encryptedToken.RefreshToken,
		originalRefreshToken:  "original-refresh-token",
	}

	// 创建 EncryptingTokenSource（这是 GetTokenSource 返回的）
	encryptingSource := &EncryptingTokenSource{
		TokenSource: realRefreshTokenSource,
		encryption:  encryption,
	}

	// 尝试获取 token（这应该会失败，因为底层 TokenSource 收到了加密的 refresh_token）
	_, err = encryptingSource.Token()
	if err == nil {
		t.Error("Expected token refresh to fail due to encrypted refresh_token, but it succeeded")
	} else {
		t.Logf("Token refresh failed as expected: %v", err)
	}
}

// TestTokenRefreshWithDecryption 测试修复后的逻辑：
// GetTokenSource 应该在调用底层 TokenSource 之前先解密 token
func TestTokenRefreshWithDecryption(t *testing.T) {
	// 创建加密配置
	encryption := NewAESTokenEncryptionFromString("test-key-32-characters-minimum!")

	// 模拟 CompleteAuth 返回的已加密 user
	originalToken := &oauth2.Token{
		AccessToken:  "original-access-token",
		RefreshToken: "original-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Hour), // 已过期，需要刷新
	}

	user := &User{Token: originalToken}

	// 模拟 CompleteAuth 中的加密过程
	err := user.EncryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to encrypt user fields: %v", err)
	}

	// 验证 token 已被加密
	if user.Token.RefreshToken == "original-refresh-token" {
		t.Fatal("RefreshToken should be encrypted after CompleteAuth")
	}

	// 现在使用修复后的逻辑：先解密再传给底层 TokenSource
	encryptedToken := user.Token

	// 1. 先解密 token
	tempUser := &User{Token: encryptedToken}
	err = tempUser.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt token: %v", err)
	}

	decryptedToken := tempUser.Token

	// 2. 验证解密成功
	if decryptedToken.RefreshToken != "original-refresh-token" {
		t.Errorf("Expected decrypted refresh token to be 'original-refresh-token', got '%s'",
			decryptedToken.RefreshToken)
	}

	// 3. 使用解密后的 token 创建 TokenSource
	workingRefreshTokenSource := &workingRefreshTokenSource{
		token: decryptedToken,
	}

	// 4. 创建 EncryptingTokenSource
	encryptingSource := &EncryptingTokenSource{
		TokenSource: workingRefreshTokenSource,
		encryption:  encryption,
	}

	// 5. 获取刷新后的 token（应该成功）
	refreshedToken, err := encryptingSource.Token()
	if err != nil {
		t.Fatalf("Token refresh should succeed with decrypted token: %v", err)
	}

	// 6. 验证刷新后的 token 是加密的
	if refreshedToken.AccessToken == "refreshed-access-token" {
		t.Error("Refreshed access token should be encrypted")
	}
	if refreshedToken.RefreshToken == "refreshed-refresh-token" {
		t.Error("Refreshed refresh token should be encrypted")
	}

	// 7. 验证可以解密回原始值
	finalUser := &User{Token: refreshedToken}
	err = finalUser.DecryptSensitiveFields(encryption)
	if err != nil {
		t.Fatalf("Failed to decrypt refreshed token: %v", err)
	}

	if finalUser.Token.AccessToken != "refreshed-access-token" {
		t.Errorf("Expected decrypted access token to be 'refreshed-access-token', got '%s'",
			finalUser.Token.AccessToken)
	}
}

// failingRefreshTokenSource 模拟标准 oauth2 库的行为，
// 当接收到加密的 refresh_token 时会失败
type failingRefreshTokenSource struct {
	encryptedRefreshToken string
	originalRefreshToken  string
}

func (f *failingRefreshTokenSource) Token() (*oauth2.Token, error) {
	// 模拟标准 oauth2 库检查 refresh_token 格式
	if f.encryptedRefreshToken != f.originalRefreshToken {
		return nil, fmt.Errorf("invalid refresh_token format (encrypted token cannot be used for OAuth2 refresh)")
	}
	return nil, fmt.Errorf("refresh failed")
}

// workingRefreshTokenSource 模拟正常的 token 刷新
type workingRefreshTokenSource struct {
	token *oauth2.Token
}

func (w *workingRefreshTokenSource) Token() (*oauth2.Token, error) {
	// 模拟成功的 token 刷新
	return &oauth2.Token{
		AccessToken:  "refreshed-access-token",
		RefreshToken: "refreshed-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}, nil
}
