package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	oauth "github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
)

func main() {
	ctx := context.Background()

	// 示例1: 微信服务号H5授权 (微信内浏览器)
	fmt.Println("=== 微信服务号H5授权示例 ===")
	h5Provider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
		Type:         "wechat-h5",
		ClientID:     os.Getenv("WECHAT_H5_APPID"),  // 服务号AppID
		ClientSecret: os.Getenv("WECHAT_H5_SECRET"), // 服务号Secret
		RedirectURL:  "https://yoursite.com/auth/wechat/h5/callback",
		// Scopes 自动设置为 ["snsapi_userinfo"] - 无需手动指定！
		Extra: map[string]string{
			"language": "zh_CN", // 用户信息语言
		},
	})
	if err != nil {
		log.Printf("创建H5 Provider失败: %v", err)
	} else {
		config := h5Provider.OAuth2Config()
		fmt.Printf("H5授权URL: %s\n", config.Endpoint.AuthURL)
		fmt.Printf("H5授权范围: %v\n", config.Scopes)
	}

	// 示例2: 微信开放平台Web授权 (PC扫码)
	fmt.Println("\n=== 微信开放平台Web授权示例 ===")
	webProvider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
		Type:         "wechat-web",
		ClientID:     os.Getenv("WECHAT_WEB_APPID"),  // 开放平台AppID
		ClientSecret: os.Getenv("WECHAT_WEB_SECRET"), // 开放平台Secret
		RedirectURL:  "https://yoursite.com/auth/wechat/web/callback",
		// Scopes 自动设置为 ["snsapi_login"] - 无需手动指定！
		Extra: map[string]string{
			"language": "zh_CN",
		},
	})
	if err != nil {
		log.Printf("创建Web Provider失败: %v", err)
	} else {
		config := webProvider.OAuth2Config()
		fmt.Printf("Web授权URL: %s\n", config.Endpoint.AuthURL)
		fmt.Printf("Web授权范围: %v\n", config.Scopes)
	}

	// 示例3: 注意！不再提供默认微信授权，必须明确选择H5或Web
	fmt.Println("\n=== 注意事项 ===")
	fmt.Println("从v2开始，不再提供默认的微信授权构造函数")
	fmt.Println("必须明确选择:")
	fmt.Println("- CreateProvider(..., Type: 'wechat-h5') 用于微信内浏览器")
	fmt.Println("- CreateProvider(..., Type: 'wechat-web') 用于PC端扫码登录")

	// 启动HTTP服务器处理回调
	fmt.Println("\n=== 启动回调服务器 ===")
	setupCallbackHandlers(h5Provider.(*providers.WeChatProvider), webProvider.(*providers.WeChatProvider))
	fmt.Println("服务器启动在 :8080")
	fmt.Println("H5回调: http://localhost:8080/auth/wechat/h5/callback")
	fmt.Println("Web回调: http://localhost:8080/auth/wechat/web/callback")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func setupCallbackHandlers(h5Provider, webProvider *providers.WeChatProvider) {
	// H5授权回调
	http.HandleFunc("/auth/wechat/h5/callback", func(w http.ResponseWriter, r *http.Request) {
		handleWeChatCallback(w, r, h5Provider, "H5")
	})

	// Web授权回调
	http.HandleFunc("/auth/wechat/web/callback", func(w http.ResponseWriter, r *http.Request) {
		handleWeChatCallback(w, r, webProvider, "Web")
	})

	// 生成授权链接
	http.HandleFunc("/auth/wechat/h5", func(w http.ResponseWriter, r *http.Request) {
		generateAuthURL(w, r, h5Provider, "H5")
	})

	http.HandleFunc("/auth/wechat/web", func(w http.ResponseWriter, r *http.Request) {
		generateAuthURL(w, r, webProvider, "Web")
	})

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head><title>微信授权类型示例</title></head>
<body>
<h1>微信授权类型示例</h1>
<h2>选择授权方式:</h2>
<ul>
<li><a href="/auth/wechat/h5">微信服务号H5授权 (微信内浏览器)</a></li>
<li><a href="/auth/wechat/web">微信开放平台Web授权 (PC扫码)</a></li>
</ul>
<p>
<strong>说明:</strong><br>
• H5授权: 适用于在微信内置浏览器中打开的网页<br>
• Web授权: 适用于PC端网站，用户需要使用微信扫码<br>
• 需要设置对应的环境变量: WECHAT_H5_APPID, WECHAT_H5_SECRET, WECHAT_WEB_APPID, WECHAT_WEB_SECRET
</p>
</body>
</html>`)
	})
}

func generateAuthURL(w http.ResponseWriter, r *http.Request, provider *providers.WeChatProvider, authType string) {
	config := provider.OAuth2Config()
	state := fmt.Sprintf("%s_%d", authType, time.Now().Unix())
	authURL := config.AuthCodeURL(state)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head><title>%s授权</title></head>
<body>
<h1>%s授权</h1>
<p>点击下面的链接进行授权:</p>
<p><a href="%s" target="_blank">点击授权</a></p>
<p>授权URL: <code>%s</code></p>
</body>
</html>`, authType, authType, authURL, authURL)
}

func handleWeChatCallback(w http.ResponseWriter, r *http.Request, provider *providers.WeChatProvider, authType string) {
	ctx := context.Background()

	// 获取授权码
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "授权失败: 未获取到授权码", http.StatusBadRequest)
		return
	}

	// 交换access token
	config := provider.OAuth2Config()
	token, err := config.Exchange(ctx, code)
	if err != nil {
		http.Error(w, fmt.Sprintf("Token交换失败: %v", err), http.StatusInternalServerError)
		return
	}

	// 获取用户信息
	user, err := provider.FetchUser(ctx, token)
	if err != nil {
		http.Error(w, fmt.Sprintf("获取用户信息失败: %v", err), http.StatusInternalServerError)
		return
	}

	// 显示结果
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head><title>%s授权成功</title></head>
<body>
<h1>%s授权成功!</h1>
<h2>用户信息:</h2>
<ul>
<li>用户ID: %s</li>
<li>昵称: %s</li>
<li>头像: <img src="%s" width="50"></li>
</ul>
<h2>Token信息:</h2>
<ul>
<li>Access Token: %s...</li>
<li>过期时间: %v</li>
<li>Refresh Token: %s...</li>
</ul>
<p><a href="/">返回首页</a></p>
</body>
</html>`,
		authType, authType,
		user.UserID, user.Name, user.AvatarURL,
		token.AccessToken[:20], token.Expiry,
		func() string {
			if token.RefreshToken != "" {
				if len(token.RefreshToken) > 20 {
					return token.RefreshToken[:20]
				}
				return token.RefreshToken
			}
			return "无"
		}())
}
