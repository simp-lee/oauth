package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	oauth "github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
)

// WeChatAuthManager 管理微信授权的智能选择
type WeChatAuthManager struct {
	h5Provider  *providers.WeChatProvider
	webProvider *providers.WeChatProvider
}

// NewWeChatAuthManager 创建微信授权管理器
func NewWeChatAuthManager(ctx context.Context) (*WeChatAuthManager, error) {
	// H5授权配置 (微信服务号)
	h5Provider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
		Type:         "wechat-h5",
		Name:         "wechat-h5",
		ClientID:     getEnv("WECHAT_H5_APPID", "your-service-account-appid"),
		ClientSecret: getEnv("WECHAT_H5_SECRET", "your-service-account-secret"),
		RedirectURL:  "https://yoursite.com/auth/wechat/h5/callback",
		// Scopes 自动设置，无需手动指定！
		Extra: map[string]string{
			"language": "zh_CN",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("创建H5 Provider失败: %v", err)
	}

	// Web授权配置 (微信开放平台)
	webProvider, err := providers.CreateProvider(ctx, oauth.ProviderConfig{
		Type:         "wechat-web",
		Name:         "wechat-web",
		ClientID:     getEnv("WECHAT_WEB_APPID", "your-open-platform-appid"),
		ClientSecret: getEnv("WECHAT_WEB_SECRET", "your-open-platform-secret"),
		RedirectURL:  "https://yoursite.com/auth/wechat/web/callback",
		// Scopes 自动设置，无需手动指定！
		Extra: map[string]string{
			"language": "zh_CN",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("创建Web Provider失败: %v", err)
	}

	return &WeChatAuthManager{
		h5Provider:  h5Provider.(*providers.WeChatProvider),
		webProvider: webProvider.(*providers.WeChatProvider),
	}, nil
}

// GetProvider 根据用户环境智能选择Provider
func (m *WeChatAuthManager) GetProvider(userAgent string) *providers.WeChatProvider {
	if isWeChatBrowser(userAgent) {
		return m.h5Provider
	}
	return m.webProvider
}

// GetAuthType 获取授权类型描述
func (m *WeChatAuthManager) GetAuthType(userAgent string) string {
	if isWeChatBrowser(userAgent) {
		return "H5 (微信内授权)"
	}
	return "Web (扫码登录)"
}

// isWeChatBrowser 检测是否为微信内置浏览器
func isWeChatBrowser(userAgent string) bool {
	return strings.Contains(strings.ToLower(userAgent), "micromessenger")
}

func main() {
	ctx := context.Background()

	// 创建微信授权管理器
	authManager, err := NewWeChatAuthManager(ctx)
	if err != nil {
		log.Fatalf("创建授权管理器失败: %v", err)
	}

	// 智能登录处理
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		userAgent := r.Header.Get("User-Agent")
		provider := authManager.GetProvider(userAgent)
		authType := authManager.GetAuthType(userAgent)

		log.Printf("检测到用户环境: %s", authType)
		log.Printf("User-Agent: %s", userAgent)

		// 生成授权URL
		config := provider.OAuth2Config()
		state := generateState() // 实际项目中应该生成安全的state
		authURL := config.AuthCodeURL(state)

		// 根据授权类型返回不同的页面
		if isWeChatBrowser(userAgent) {
			// 微信内直接跳转
			http.Redirect(w, r, authURL, http.StatusFound)
		} else {
			// 其他浏览器显示说明页面
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head>
    <title>微信登录</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        body { font-family: Arial, sans-serif; text-align: center; padding: 50px; }
        .login-box { max-width: 400px; margin: 0 auto; padding: 20px; border: 1px solid #ddd; border-radius: 8px; }
        .qr-hint { color: #666; margin-top: 20px; }
        .auth-btn { background: #1aad19; color: white; padding: 12px 20px; border: none; border-radius: 4px; cursor: pointer; text-decoration: none; display: inline-block; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>🔲 微信扫码登录</h2>
        <p>检测到您在电脑或其他浏览器中访问</p>
        <a href="%s" class="auth-btn">点击进行微信扫码登录</a>
        <div class="qr-hint">
            <p>⚠️ 注意事项：</p>
            <p>• 点击按钮后会打开微信授权页面</p>
            <p>• 请使用微信扫描页面上的二维码</p>
            <p>• 扫码后在微信中确认授权</p>
        </div>
    </div>
</body>
</html>`, authURL)
		}
	})

	// H5回调处理
	http.HandleFunc("/auth/wechat/h5/callback", func(w http.ResponseWriter, r *http.Request) {
		handleCallback(w, r, authManager.h5Provider, "H5")
	})

	// Web回调处理
	http.HandleFunc("/auth/wechat/web/callback", func(w http.ResponseWriter, r *http.Request) {
		handleCallback(w, r, authManager.webProvider, "Web")
	})

	// 首页 - 展示智能检测信息
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		userAgent := r.Header.Get("User-Agent")
		authType := authManager.GetAuthType(userAgent)

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head>
    <title>微信授权智能检测示例</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; line-height: 1.6; }
        .detection-info { background: #f0f8ff; padding: 15px; border-radius: 8px; margin: 20px 0; }
        .login-btn { background: #1aad19; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; text-decoration: none; }
        .user-agent { word-break: break-all; font-size: 12px; color: #666; }
    </style>
</head>
<body>
    <h1>🎯 微信授权智能检测示例</h1>
    
    <div class="detection-info">
        <h3>🔍 检测结果:</h3>
        <p><strong>推荐授权方式:</strong> %s</p>
        <p><strong>原因:</strong> %s</p>
    </div>
    
    <div>
        <h3>📱 开始登录:</h3>
        <a href="/login" class="login-btn">微信登录 (智能选择)</a>
    </div>
    
    <div style="margin-top: 30px;">
        <h3>🔧 技术信息:</h3>
        <p><strong>User-Agent:</strong></p>
        <div class="user-agent">%s</div>
    </div>
    
    <div style="margin-top: 30px;">
        <h3>📋 授权类型说明:</h3>
        <ul>
            <li><strong>H5授权:</strong> 微信内浏览器，无感知授权，用户体验最佳</li>
            <li><strong>Web授权:</strong> 其他浏览器，需要扫码，兼容性最好</li>
        </ul>
    </div>
</body>
</html>`,
			authType,
			getReasonForAuthType(userAgent),
			userAgent)
	})

	fmt.Println("🚀 微信授权智能检测服务启动")
	fmt.Println("📱 访问 http://localhost:8080 查看智能检测效果")
	fmt.Println("💡 尝试在微信内和普通浏览器中分别访问，查看不同的处理方式")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// handleCallback 通用回调处理
func handleCallback(w http.ResponseWriter, r *http.Request, provider *providers.WeChatProvider, authType string) {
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

	// 显示成功页面
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head>
    <title>%s授权成功</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .success-box { background: #d4edda; border: 1px solid #c3e6cb; color: #155724; padding: 15px; border-radius: 8px; }
        .user-info { background: #f8f9fa; padding: 15px; border-radius: 8px; margin: 20px 0; }
        .avatar { width: 80px; height: 80px; border-radius: 50%%; }
    </style>
</head>
<body>
    <div class="success-box">
        <h2>✅ %s授权成功!</h2>
        <p>成功使用微信%s授权方式登录</p>
    </div>
    
    <div class="user-info">
        <h3>👤 用户信息:</h3>
        <img src="%s" alt="头像" class="avatar"><br>
        <p><strong>用户ID:</strong> %s</p>
        <p><strong>昵称:</strong> %s</p>
        <p><strong>Provider:</strong> %s</p>
    </div>
    
    <p><a href="/">🏠 返回首页</a></p>
</body>
</html>`,
		authType, authType, authType,
		user.AvatarURL, user.UserID, user.Name, user.Provider)
}

// getReasonForAuthType 获取选择某种授权类型的原因
func getReasonForAuthType(userAgent string) string {
	if isWeChatBrowser(userAgent) {
		return "检测到微信内置浏览器，使用H5授权可提供无感知的最佳用户体验"
	}
	return "检测到非微信浏览器，使用Web授权通过扫码方式兼容所有平台"
}

// generateState 生成状态码 (实际项目中应该使用加密安全的随机字符串)
func generateState() string {
	return "demo_state_12345"
}

// getEnv 获取环境变量，如果不存在则返回默认值
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
