# WeChatTokenSource 并发安全修复报告

## 问题描述
原始的 `WeChatTokenSource` 存在严重的并发安全问题：
- 多个 goroutine 可能同时调用 `Token()` 方法
- 存在数据竞争：`token` 和 `refreshToken` 字段被并发读写
- 缺乏同步机制导致刷新次数放大和资源浪费
- 可能出现 token 指针竞争，读到不一致状态

## 并发风险分析
1. **数据竞争**：`ts.token` 和 `ts.refreshToken` 字段在无锁情况下被多个 goroutine 访问
2. **重复刷新**：多个 goroutine 同时检测到 token 过期，导致多次并发刷新请求
3. **资源浪费**：不必要的网络请求可能触发 API 限制
4. **状态不一致**：token 更新过程中可能读到中间状态

## 解决方案

### 1. 添加并发保护字段
```go
type WeChatTokenSource struct {
    // ... 原有字段
    
    // 并发保护
    mu    sync.RWMutex      // 保护 token 和 refreshToken 字段
    group singleflight.Group // 防止重复刷新
    
    // 可选的测试端点覆盖
    refreshEndpoint string
}
```

### 2. 重构 Token() 方法
- 使用 `sync.RWMutex` 保护字段访问
- 使用 `singleflight.Group` 确保同时只有一个刷新操作
- 读写分离：快速路径使用读锁，刷新时使用写锁

### 3. 核心改进点

#### 读取优化
```go
// 首先使用读锁检查当前 token 是否有效
ts.mu.RLock()
if ts.token != nil && ts.token.Valid() && time.Until(ts.token.Expiry) > time.Minute {
    token := ts.token
    ts.mu.RUnlock()
    return token, nil
}
refreshToken := ts.refreshToken
ts.mu.RUnlock()
```

#### Singleflight 防重复
```go
// 使用 singleflight 确保同时只有一个刷新操作
result, err, shared := ts.group.Do("refresh", func() (interface{}, error) {
    return ts.doRefreshToken()
})
```

#### 安全状态更新
```go
// 使用写锁更新状态
ts.mu.Lock()
ts.token = refreshedToken
if refreshedToken.RefreshToken != "" {
    ts.refreshToken = refreshedToken.RefreshToken
}
ts.mu.Unlock()
```

## 测试验证

### 并发测试
- 创建 10 个并发 goroutine 同时请求 token
- 验证只进行一次网络刷新调用（singleflight 效果）
- 验证所有 goroutine 获得相同的有效 token

### 顺序测试  
- 验证多次顺序刷新的正确性
- 确保 refresh token 正确更新

### 测试结果
```
=== RUN   TestWeChatTokenSourceConcurrencySafety
--- PASS: TestWeChatTokenSourceConcurrencySafety (0.11s)

=== RUN   TestWeChatTokenSourceSequentialRefresh  
--- PASS: TestWeChatTokenSourceSequentialRefresh (0.01s)
```

## 性能影响

### 优化效果
- **减少网络请求**：singleflight 避免重复刷新
- **降低延迟**：读锁允许并发读取有效 token
- **提升稳定性**：消除数据竞争

### 开销分析
- **内存开销**：增加 `sync.RWMutex` 和 `singleflight.Group`（可忽略）
- **CPU开销**：锁操作开销极小，读多写少场景下性能优秀
- **网络优化**：显著减少不必要的 API 调用

## 兼容性
- ✅ 完全向后兼容
- ✅ 不改变公共 API
- ✅ 保持所有原有功能
- ✅ 新增测试支持（通过 `refreshEndpoint` 字段）

## 安全增强
- ✅ 消除数据竞争
- ✅ 防止 token 状态不一致
- ✅ 避免 API 限制风险
- ✅ 提升系统稳定性

## 结论
此修复彻底解决了 `WeChatTokenSource` 的并发安全问题，通过合理的锁设计和 singleflight 模式，在保证线程安全的同时优化了性能。这是一个重要的安全和稳定性改进。
