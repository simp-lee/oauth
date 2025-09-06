# Service.Close 错误状态区分改进

## 问题描述
原有的 `GetProvider` 方法在两种不同的错误情况下都返回相同的结果 `(nil, false)`：
1. **提供商未注册**：正常的配置问题
2. **服务已关闭**：服务生命周期管理问题

这导致业务层无法区分这两种本质不同的错误状态，可能误判为配置问题。

## 解决方案
修改 `GetProvider` 方法签名，增加错误返回值来明确区分不同状态：

### 新的方法签名
```go
// 修改前
func (s *Service) GetProvider(name string) (Provider, bool)

// 修改后  
func (s *Service) GetProvider(name string) (Provider, bool, error)
```

### 返回值语义
- `(provider, true, nil)` - 提供商存在且可用
- `(nil, false, nil)` - 提供商未注册（配置问题）
- `(nil, false, ErrServiceClosed)` - 服务已关闭（生命周期问题）

## 代码变更

### 1. 核心方法改进 (oauth.go)
```go
// GetProvider returns a registered provider by name.
// Returns (provider, true, nil) if provider exists,
// (nil, false, nil) if provider is not registered,
// (nil, false, ErrServiceClosed) if service is closed.
func (s *Service) GetProvider(name string) (Provider, bool, error) {
	if err := s.checkClosed(); err != nil {
		return nil, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	provider, exists := s.providers[name]
	return provider, exists, nil
}
```

### 2. 内部调用更新
更新了 `GetTokenSource` 方法中的调用：
```go
// 修改前
provider, exists := s.GetProvider(providerName)
if !exists {
	return nil, ErrProviderNotFound
}

// 修改后
provider, exists, err := s.GetProvider(providerName)
if err != nil {
	return nil, err
}
if !exists {
	return nil, ErrProviderNotFound
}
```

### 3. 示例代码更新
更新了所有示例文件中的 `GetProvider` 调用，增加了适当的错误处理：
```go
// 修改前
provider, exists := service.GetProvider("wechat")
if !exists {
	return fmt.Errorf("WeChat provider not found")
}

// 修改后
provider, exists, err := service.GetProvider("wechat")
if err != nil {
	return fmt.Errorf("service error: %w", err)
}
if !exists {
	return fmt.Errorf("WeChat provider not found")
}
```

## 测试验证

### 新增测试场景 (service_close_test.go)
1. **提供商存在时的正常调用**
2. **提供商不存在时的错误返回**
3. **服务关闭后的错误返回**
4. **服务关闭后查询不存在提供商的错误返回**

### 测试结果
```
=== RUN   TestGetProviderDistinctErrorStates
=== RUN   TestGetProviderDistinctErrorStates/GetProvider_with_existing_provider
=== RUN   TestGetProviderDistinctErrorStates/GetProvider_with_non-existing_provider
=== RUN   TestGetProviderDistinctErrorStates/GetProvider_after_service_closed
=== RUN   TestGetProviderDistinctErrorStates/GetProvider_with_nonexistent_provider_after_service_closed
--- PASS: TestGetProviderDistinctErrorStates (0.00s)
```

## 业务价值

### 改进前的问题
```go
provider, exists := service.GetProvider("github")
if !exists {
	// 无法区分是配置错误还是服务已关闭
	log.Error("GitHub provider not found") // 可能误判
}
```

### 改进后的明确处理
```go
provider, exists, err := service.GetProvider("github")
if err == ErrServiceClosed {
	log.Error("Service has been closed, cannot proceed")
	return ErrServiceUnavailable
} else if !exists {
	log.Error("GitHub provider not registered, check configuration")
	return ErrMisconfiguration
}
```

## 向前兼容性
这是一个**破坏性变更**，需要更新所有现有的 `GetProvider` 调用。但这个改进提供了：
- 更清晰的错误语义
- 更好的调试体验
- 更准确的错误处理

## 修改文件列表
- `oauth.go` - 核心方法改进
- `optimizations_test.go` - 测试调用更新
- `examples/wechat-refresh/main.go` - 示例代码更新
- `service_close_test.go` - 新增专项测试

## 结论
✅ 错误状态区分明确化  
✅ 业务层误判问题解决  
✅ 错误处理更加精确  
✅ 所有测试通过验证
