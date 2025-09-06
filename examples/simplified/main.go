package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
)

// 示例：简化后的新API用法
func main() {
	// 1. 创建配置
	cfg := oauth.DefaultConfig("http://localhost:8080")

	// 2. 直接配置加密 - 设置加密密钥即可启用加密
	cfg.EncryptionKey = getEnv("OAUTH_ENC_KEY", "a-very-strong-secret-key-with-sufficient-length")

	// 3. 直接设置超时
	cfg.HTTPTimeout = 20 * time.Second

	// 4. 创建服务
	svc, err := oauth.NewService(cfg)
	if err != nil {
		log.Fatalf("create service: %v", err)
	}
	defer svc.Close()

	// 5. 创建并注册提供者
	ctx := context.Background()

	// WeChat 提供者
	wechatProvider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
		Name:         "wechat",
		Type:         "wechat",
		ClientID:     getEnv("WECHAT_APP_ID", "your-wechat-app-id"),
		ClientSecret: getEnv("WECHAT_APP_SECRET", "your-wechat-app-secret"),
		RedirectURL:  "http://localhost:8080/auth/callback/wechat",
		Scopes:       []string{"snsapi_login"},
		Extra:        map[string]string{"language": "zh_CN"},
	})
	if err != nil {
		log.Fatalf("create wechat provider: %v", err)
	}

	if err := svc.RegisterProvider(wechatProvider); err != nil {
		log.Fatalf("register wechat provider: %v", err)
	}

	// Google 提供者
	googleProvider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
		Name:         "google",
		Type:         "google",
		ClientID:     getEnv("GOOGLE_CLIENT_ID", "your-google-client-id"),
		ClientSecret: getEnv("GOOGLE_CLIENT_SECRET", "your-google-client-secret"),
		RedirectURL:  "http://localhost:8080/auth/callback/google",
		Scopes:       []string{"openid", "profile", "email"},
	})
	if err != nil {
		log.Printf("Warning: failed to create google provider: %v", err)
	} else {
		if err := svc.RegisterProvider(googleProvider); err != nil {
			log.Fatalf("register google provider: %v", err)
		}
	}

	// 设置路由
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		provider := r.URL.Query().Get("provider")
		if provider == "" {
			provider = "wechat"
		}

		url, err := svc.BeginAuth(r.Context(), provider)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, url, http.StatusFound)
	})

	http.HandleFunc("/auth/callback/wechat", handleCallback(svc))
	http.HandleFunc("/auth/callback/google", handleCallback(svc))

	log.Println("Server starting on http://localhost:8080")
	log.Println("Visit: http://localhost:8080/login?provider=wechat")
	log.Println("Visit: http://localhost:8080/login?provider=google")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func handleCallback(svc *oauth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>OAuth Success</title></head>
<body>
<h1>认证成功！</h1>
<p><strong>提供者:</strong> ` + user.Provider + `</p>
<p><strong>用户ID:</strong> ` + user.UserID + `</p>
<p><strong>姓名:</strong> ` + user.Name + `</p>
<p><strong>邮箱:</strong> ` + user.Email + `</p>
</body>
</html>`))
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
