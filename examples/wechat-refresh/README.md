# WeChat Token 刷新示例

此示例展示了如何使用内置的 WeChat provider 进行 token 刷新。**WeChat 现在支持两种明确的授权类型！**

> **重要说明**: 从v2开始，必须明确选择微信授权类型：
> - `wechat-h5`: 微信服务号网页授权 (微信内浏览器)
> - `wechat-web`: 微信开放平台网站授权 (PC扫码登录)

## 🎉 明确的授权类型

现在需要明确选择微信授权类型：

```go
// 微信服务号网页授权 (微信内浏览器)
config.AddProvider("wechat-h5", "service-account-app-id", "service-account-secret", "snsapi_userinfo")

// 微信开放平台网站授权 (PC扫码登录)
config.AddProvider("wechat-web", "open-platform-app-id", "open-platform-secret", "snsapi_login")

// 其他provider保持不变
config.AddProvider("google", "google-id", "google-secret", "openid", "profile", "email")
config.AddProvider("github", "github-id", "github-secret", "user:email")

service, _ := oauth.NewService(config)
// 所有provider自动创建和注册 ✅
```

## 运行示例

```bash
go run main.go
```

## 三种刷新方式

### 1. 手动刷新
```go
// 🔥 现在所有提供程序都使用统一的 API
provider, _ := service.GetProvider("wechat-h5")  // 或 "wechat-web"
tokenSource := provider.TokenSource(ctx, user.Token) // 微信自动使用专用刷新接口
freshToken, err := tokenSource.Token() 
user.Token = freshToken
```

### 2. 自动刷新的 HTTP 客户端
```go
provider, _ := service.GetProvider("wechat-h5")  // 或 "wechat-web"
tokenSource := provider.TokenSource(ctx, user.Token)
client := oauth2.NewClient(ctx, tokenSource)
resp, err := client.Get("https://api.weixin.qq.com/sns/userinfo?...") // 自动刷新
```

### 3. 检查并刷新
```go
if user.Token.Expiry.Before(time.Now().Add(5*time.Minute)) {
    provider, _ := service.GetProvider("wechat-h5")  // 或 "wechat-web"
    tokenSource := provider.TokenSource(ctx, user.Token)
    user.Token, _ = tokenSource.Token() // 提前刷新 token
}
```

## 🚀 授权类型对比

### H5授权 (微信内浏览器)
```go
// ✅ 服务号网页授权
config.AddProvider("wechat-h5", "service-account-appid", "service-account-secret", "snsapi_userinfo")
```

### Web授权 (PC扫码登录)
```go
// ✅ 开放平台网站授权
config.AddProvider("wechat-web", "open-platform-appid", "open-platform-secret", "snsapi_login")
```

## 特性优势

- ✅ **明确类型**: 清楚区分H5和Web授权场景
- ✅ **统一 API**: 和 Google、GitHub 完全一致的使用方式
- ✅ **自动注册**: 无需手动创建和注册 provider
- ✅ **标准刷新**: 使用 `oauth2.TokenSource` 自动处理 token 刷新

## 支持的内置 Providers

| Provider | 使用方式 |
|----------|----------|
| Google | `config.AddProvider("google", id, secret, "openid", "profile", "email")` |
| GitHub | `config.AddProvider("github", id, secret, "user:email")` |
| **WeChat H5** | `config.AddProvider("wechat-h5", appID, secret, "snsapi_userinfo")` |
| **WeChat Web** | `config.AddProvider("wechat-web", appID, secret, "snsapi_login")` |
| Generic OIDC | 需要额外配置 `IssuerURL` |

## 注意事项

1. WeChat 的 refresh token 也会过期（通常 30 天）
2. 建议提前 5-10 分钟刷新 access token
3. 示例中使用的是假 token，实际使用需要真实的认证流程
4. WeChat 专有的配置（如语言）可通过 `Extra` 字段传递
5. **重要**: 
   - **wechat-h5**: 微信服务号网页授权，scope: `snsapi_base` 或 `snsapi_userinfo`
   - **wechat-web**: 微信开放平台网站授权，scope: `snsapi_login`
