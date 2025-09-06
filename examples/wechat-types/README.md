# 微信授权类型使用示例

本示例展示如何使用不同的微信授权类型。

## 支持的授权类型

### 1. 微信服务号网页授权 (H5)
- **使用场景**: 在微信内置浏览器中打开的网页
- **AppID类型**: 微信服务号 AppID
- **授权范围**: `snsapi_base` (静默授权，仅返回openid) 或 `snsapi_userinfo` (需要用户确认，返回完整用户信息)

### 2. 微信开放平台网站授权 (Web)  
- **使用场景**: PC端网站，使用扫码登录
- **AppID类型**: 微信开放平台 AppID
- **授权范围**: `snsapi_login` (扫码登录)

## 使用方法

```go
// H5授权 (微信内浏览器) - 最简配置
provider, err := providers.NewWeChatH5Provider(ctx, oauth.ProviderConfig{
    ClientID:     "your_service_account_appid",
    ClientSecret: "your_service_account_secret", 
    RedirectURL:  "https://yoursite.com/auth/callback",
    // Scopes 自动设置为 ["snsapi_userinfo"] - 无需手动指定！
})

// Web授权 (PC扫码) - 最简配置
provider, err := providers.NewWeChatWebProvider(ctx, oauth.ProviderConfig{
    ClientID:     "your_open_platform_appid",
    ClientSecret: "your_open_platform_secret",
    RedirectURL:  "https://yoursite.com/auth/callback", 
    // Scopes 自动设置为 ["snsapi_login"] - 无需手动指定！
})

// 高级用法 - 自定义H5授权范围（可选）
provider, err := providers.NewWeChatH5Provider(ctx, oauth.ProviderConfig{
    ClientID:     "your_service_account_appid",
    ClientSecret: "your_service_account_secret",
    RedirectURL:  "https://yoursite.com/auth/callback",
    Scopes:       []string{"snsapi_base"}, // 静默授权，仅获取openid
})
```

## 重要说明

1. **AppID类型不同**: 服务号和开放平台使用不同的AppID，不能混用
2. **授权域名配置**: 需要在对应平台配置授权回调域名
3. **授权范围**: 不同类型支持不同的scope，库会自动验证并设置默认值
4. **用户信息获取**: 两种授权方式返回的用户信息结构相同，但获取方式不同

## 参考文档

- [微信服务号网页授权](https://developers.weixin.qq.com/doc/offiaccount/OA_Web_Apps/Wechat_webpage_authorization.html)
- [微信开放平台网站授权](https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html)
