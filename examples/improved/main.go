package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
)

// 演示改进后的Context使用和资源管理
func main() {
	// 设置信号处理以优雅关闭
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// BaseURL必须是你应用的公共URL
	cfg := oauth.DefaultConfig("http://localhost:8080")

	// 创建OAuth服务
	svc, err := oauth.NewService(cfg)
	if err != nil {
		log.Fatalf("创建OAuth服务失败: %v", err)
	}

	// Register GitHub provider
	githubProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
		Name:         "github",
		Type:         "github",
		ClientID:     getEnv("GITHUB_CLIENT_ID", "your-github-client-id"),
		ClientSecret: getEnv("GITHUB_CLIENT_SECRET", "your-github-client-secret"),
		Scopes:       []string{"user:email"},
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := svc.RegisterProvider(githubProvider); err != nil {
		log.Fatal(err)
	}

	// 可选：添加Google提供商
	if googleClientID := getEnv("GOOGLE_CLIENT_ID", ""); googleClientID != "" {
		googleProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
			Name:         "google",
			Type:         "google",
			ClientID:     googleClientID,
			ClientSecret: getEnv("GOOGLE_CLIENT_SECRET", "your-google-client-secret"),
			Scopes:       []string{"openid", "profile", "email"},
		})
		if err != nil {
			log.Fatal(err)
		}
		if err := svc.RegisterProvider(googleProvider); err != nil {
			log.Fatal(err)
		}
	}

	// 确保服务会被正确关闭
	defer func() {
		if err := svc.Close(); err != nil {
			log.Printf("关闭OAuth服务时出错: %v", err)
		} else {
			log.Println("OAuth服务已正确关闭")
		}
	}()

	// 启动认证流程：重定向用户到提供商授权URL
	http.HandleFunc("/login/", func(w http.ResponseWriter, r *http.Request) {
		// 从URL路径提取提供商名称
		provider := r.URL.Path[len("/login/"):]
		if provider == "" {
			http.Error(w, "请指定提供商 (github 或 google)", http.StatusBadRequest)
			return
		}

		// 使用请求的context开始认证
		url, err := svc.BeginAuth(r.Context(), provider)
		if err != nil {
			log.Printf("开始认证失败 (提供商: %s): %v", provider, err)
			http.Error(w, "认证失败: "+err.Error(), http.StatusInternalServerError)
			return
		}

		log.Printf("重定向用户到 %s 认证页面", provider)
		http.Redirect(w, r, url, http.StatusFound)
	})

	// 完成认证流程：处理回调并返回认证用户信息
	http.HandleFunc("/auth/callback/", func(w http.ResponseWriter, r *http.Request) {
		// 从URL路径提取提供商名称
		provider := r.URL.Path[len("/auth/callback/"):]
		if provider == "" {
			http.Error(w, "请指定提供商", http.StatusBadRequest)
			return
		}

		// 使用请求的context完成认证
		user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
		if err != nil {
			log.Printf("完成认证失败 (提供商: %s): %v", provider, err)
			http.Error(w, "认证失败: "+err.Error(), http.StatusBadRequest)
			return
		}

		log.Printf("用户认证成功: %s (来自 %s)", user.GetDisplayName(), provider)

		// 返回用户信息
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(user); err != nil {
			log.Printf("序列化用户信息失败: %v", err)
		}
	})

	// 健康检查端点
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		providers := svc.ListProviders()
		response := map[string]interface{}{
			"status":             "ok",
			"providers":          providers,
			"encryption_enabled": svc.IsEncryptionEnabled(),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	})

	// 首页展示可用的提供商
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		providers := svc.ListProviders()
		w.Header().Set("Content-Type", "text/html")

		html := `<html><body><h1>OAuth认证示例</h1><h2>可用的提供商:</h2><ul>`
		for _, provider := range providers {
			html += `<li><a href="/login/` + provider + `">使用 ` + provider + ` 登录</a></li>`
		}
		html += `</ul><p><a href="/health">健康检查</a></p></body></html>`

		w.Write([]byte(html))
	})

	// 创建HTTP服务器
	server := &http.Server{
		Addr:         ":8080",
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// 在goroutine中启动服务器
	go func() {
		log.Println("服务器启动在 :8080")
		log.Println("访问 http://localhost:8080 开始OAuth流程")
		if err := server.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatalf("HTTP服务器错误: %v", err)
		}
	}()

	// 等待信号以优雅关闭
	<-sigChan
	log.Println("收到关闭信号，正在优雅关闭...")

	// 给服务器30秒时间完成现有请求
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP服务器关闭错误: %v", err)
	} else {
		log.Println("HTTP服务器已优雅关闭")
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
