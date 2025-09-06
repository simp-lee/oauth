package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
	"golang.org/x/oauth2"
)

func main() {
	// 配置 WeChat OAuth - 现在使用内置 provider！
	config := &oauth.Config{}

	service, err := oauth.NewService(config)
	if err != nil {
		log.Fatal(err)
	}
	defer service.Close()

	// Register WeChat H5 provider (for WeChat in-browser)
	// 🎉 最简配置 - 只需要 ClientID 和 ClientSecret！
	wechatProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
		Name:         "wechat-h5",
		Type:         "wechat-h5",
		ClientID:     "your-service-account-app-id",
		ClientSecret: "your-service-account-app-secret",
		// Scopes 会自动设置为 ["snsapi_userinfo"] - 无需手动指定！
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := service.RegisterProvider(wechatProvider); err != nil {
		log.Fatal(err)
	}

	fmt.Println("✅ WeChat 现在是内置 provider，使用起来和 Google/GitHub 一样简单！")

	// 模拟已获得的用户 token（通常来自登录流程）
	existingToken := &oauth2.Token{
		AccessToken:  "existing-access-token",
		RefreshToken: "existing-refresh-token",
		Expiry:       time.Now().Add(-1 * time.Hour), // 已过期的 token
		TokenType:    "Bearer",
	}

	user := &oauth.User{
		Provider: "wechat",
		UserID:   "test-openid",
		Token:    existingToken,
	}

	// 方法 1: 手动刷新 token
	fmt.Println("=== 方法 1: 手动刷新 token ===")
	if err := refreshTokenManually(service, user); err != nil {
		log.Printf("手动刷新失败: %v", err)
	}

	// 方法 2: 使用自动刷新的 HTTP 客户端
	fmt.Println("\n=== 方法 2: 自动刷新的 HTTP 客户端 ===")
	if err := useAutoRefreshClient(service, user); err != nil {
		log.Printf("自动刷新客户端失败: %v", err)
	}

	// 方法 3: 检查 token 有效性并刷新
	fmt.Println("\n=== 方法 3: 检查并刷新 ===")
	if err := checkAndRefreshToken(service, user); err != nil {
		log.Printf("检查并刷新失败: %v", err)
	}
}

// 方法 1: 手动刷新 token
func refreshTokenManually(service *oauth.Service, user *oauth.User) error {
	provider, exists, err := service.GetProvider("wechat")
	if err != nil {
		return fmt.Errorf("service error: %w", err)
	}
	if !exists {
		return fmt.Errorf("WeChat provider not found")
	}

	// 直接使用 Provider.TokenSource，微信会自动使用专用的刷新接口
	tokenSource := provider.TokenSource(context.Background(), user.Token)

	// 获取新的 token（如果需要会自动刷新）
	freshToken, err := tokenSource.Token()
	if err != nil {
		return fmt.Errorf("failed to refresh token: %w", err)
	}

	// 更新用户的 token
	user.Token = freshToken
	fmt.Printf("Token 刷新成功! 新的过期时间: %v\n", freshToken.Expiry)

	return nil
}

// 方法 2: 使用自动刷新的 HTTP 客户端
func useAutoRefreshClient(service *oauth.Service, user *oauth.User) error {
	provider, exists, err := service.GetProvider("wechat")
	if err != nil {
		return fmt.Errorf("service error: %w", err)
	}
	if !exists {
		return fmt.Errorf("WeChat provider not found")
	}

	// 直接使用 Provider.TokenSource
	tokenSource := provider.TokenSource(context.Background(), user.Token)
	client := oauth2.NewClient(context.Background(), tokenSource)

	// 使用客户端进行 API 调用，token 会自动刷新
	openid := "test-openid" // 实际使用中从 user.UserID 获取
	userInfoURL := fmt.Sprintf("https://api.weixin.qq.com/sns/userinfo?openid=%s&lang=zh_CN", openid)

	resp, err := client.Get(userInfoURL)
	if err != nil {
		return fmt.Errorf("failed to call WeChat API: %w", err)
	}
	defer resp.Body.Close()

	fmt.Printf("WeChat API 调用成功! 状态码: %d\n", resp.StatusCode)

	// token 可能已经被自动刷新，获取最新的 token
	currentToken, err := tokenSource.Token()
	if err == nil {
		user.Token = currentToken
		fmt.Printf("当前 token 过期时间: %v\n", currentToken.Expiry)
	}

	return nil
}

// 方法 3: 检查 token 有效性并刷新
func checkAndRefreshToken(service *oauth.Service, user *oauth.User) error {
	// 检查 token 是否即将过期（提前 5 分钟）
	if user.Token != nil && user.Token.Expiry.Before(time.Now().Add(5*time.Minute)) {
		fmt.Println("Token 即将过期，正在刷新...")

		provider, exists, err := service.GetProvider("wechat")
		if err != nil {
			return fmt.Errorf("service error: %w", err)
		}
		if !exists {
			return fmt.Errorf("WeChat provider not found")
		}

		tokenSource := provider.TokenSource(context.Background(), user.Token)
		freshToken, err := tokenSource.Token()
		if err != nil {
			return fmt.Errorf("failed to refresh token: %w", err)
		}

		user.Token = freshToken
		fmt.Printf("Token 刷新完成! 新的过期时间: %v\n", freshToken.Expiry)
	} else {
		fmt.Println("Token 仍然有效，无需刷新")
	}

	return nil
}

// 辅助函数：为生产环境提供的 token 刷新中间件
func TokenRefreshMiddleware(service *oauth.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 从请求中获取用户信息（实际实现中可能从 session/JWT 中获取）
			// user := getUserFromRequest(r)

			// 检查并刷新 token
			// if err := checkAndRefreshToken(service, user); err != nil {
			//     http.Error(w, "Token refresh failed", http.StatusUnauthorized)
			//     return
			// }

			next.ServeHTTP(w, r)
		})
	}
}
