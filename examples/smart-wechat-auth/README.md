# 智能微信授权示例

这个示例展示了如何根据用户访问环境智能选择H5或Web授权方式。

## 🎯 核心特性

- **🔍 智能检测**: 自动识别微信内置浏览器 vs 其他浏览器
- **🎪 无缝切换**: 同一个登录入口，不同环境使用不同授权方式
- **👥 最佳体验**: 微信内用户无感知授权，其他用户扫码登录

## 🚀 运行示例

```bash
# 设置环境变量 (可选，有默认值)
export WECHAT_H5_APPID="your-service-account-appid"
export WECHAT_H5_SECRET="your-service-account-secret" 
export WECHAT_WEB_APPID="your-open-platform-appid"
export WECHAT_WEB_SECRET="your-open-platform-secret"

# 运行服务
go run main.go
```

访问 http://localhost:8080 查看效果

## 🧪 测试方法

### 1. 桌面浏览器测试
- 在Chrome/Firefox/Safari中访问 http://localhost:8080
- 会显示"Web授权(扫码登录)"
- 点击登录会看到扫码说明页面

### 2. 微信内浏览器测试
- 将链接发送到微信(可以发给文件传输助手)
- 在微信内点击链接访问
- 会显示"H5授权(微信内授权)"
- 点击登录会直接跳转授权页面

### 3. 移动端其他浏览器测试
- 在手机的Safari/Chrome中访问
- 会显示"Web授权(扫码登录)"
- 适合移动端网站在非微信环境下使用

## 🎨 智能检测逻辑

```go
func isWeChatBrowser(userAgent string) bool {
    return strings.Contains(strings.ToLower(userAgent), "micromessenger")
}

func (m *WeChatAuthManager) GetProvider(userAgent string) *providers.WeChatProvider {
    if isWeChatBrowser(userAgent) {
        return m.h5Provider  // 微信内使用H5授权
    }
    return m.webProvider     // 其他浏览器使用Web授权
}
```

## 📋 实际部署建议

### 1. 生产环境配置
```go
// 使用环境变量配置不同环境的AppID
h5Config := oauth.ProviderConfig{
    ClientID:     os.Getenv("WECHAT_H5_APPID"),
    ClientSecret: os.Getenv("WECHAT_H5_SECRET"),
    RedirectURL:  "https://yoursite.com/auth/wechat/h5/callback",
}

webConfig := oauth.ProviderConfig{
    ClientID:     os.Getenv("WECHAT_WEB_APPID"), 
    ClientSecret: os.Getenv("WECHAT_WEB_SECRET"),
    RedirectURL:  "https://yoursite.com/auth/wechat/web/callback",
}
```

### 2. 域名配置
```
H5授权域名配置:
- 在微信公众平台配置JS接口安全域名
- 设置: yoursite.com

Web授权域名配置:  
- 在微信开放平台配置网站应用授权回调域
- 设置: https://yoursite.com/auth/wechat/web/callback
```

### 3. 安全建议
```go
// 1. 使用安全的state生成
func generateSecureState() string {
    b := make([]byte, 32)
    rand.Read(b)
    return base64.URLEncoding.EncodeToString(b)
}

// 2. 验证state防止CSRF攻击
func validateState(receivedState, expectedState string) bool {
    return receivedState == expectedState
}

// 3. 使用HTTPS
// 生产环境必须使用HTTPS，微信要求授权回调必须是HTTPS
```

## 🎪 用户体验对比

| 访问方式 | 检测结果 | 授权流程 | 用户体验 |
|---------|----------|----------|----------|
| **微信内点击链接** | H5授权 | 直接跳转授权页面 | ⭐⭐⭐⭐⭐ 无感知 |
| **PC浏览器访问** | Web授权 | 显示扫码说明→扫码 | ⭐⭐⭐⭐ 清晰明了 |
| **手机浏览器访问** | Web授权 | 显示扫码说明→扫码 | ⭐⭐⭐ 需要切换应用 |

## 🔧 进阶功能

### 1. 添加授权状态缓存
```go
// 缓存用户授权状态，避免重复授权
type AuthCache struct {
    store map[string]*oauth.User
    mutex sync.RWMutex
}
```

### 2. 支持自定义回调
```go
// 允许业务层自定义授权成功后的处理逻辑
type AuthSuccessHandler func(user *oauth.User, authType string) error
```

### 3. 添加授权失败重试
```go
// 授权失败时提供重试选项
func handleAuthError(w http.ResponseWriter, err error, retryURL string) {
    // 显示友好的错误页面和重试按钮
}
```

这个示例展示了生产级别的微信授权智能检测实现，可以直接用于实际项目中。
