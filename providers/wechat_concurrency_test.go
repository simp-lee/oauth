package providers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestWeChatTokenSourceConcurrencySafety(t *testing.T) {
	// 创建测试服务器来模拟微信的刷新端点
	refreshCallCount := 0
	var refreshMutex sync.Mutex

	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshMutex.Lock()
		refreshCallCount++
		callNum := refreshCallCount
		refreshMutex.Unlock()

		// 模拟网络延迟
		time.Sleep(100 * time.Millisecond)

		// 返回新的 token
		response := `{
			"access_token": "new_access_token_` + fmt.Sprintf("%d", callNum) + `",
			"expires_in": 7200,
			"refresh_token": "new_refresh_token_` + fmt.Sprintf("%d", callNum) + `",
			"openid": "test_openid",
			"scope": "snsapi_userinfo"
		}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(response))
	}))
	defer testServer.Close()

	// 创建 WeChatTokenSource
	config := &oauth2.Config{
		ClientID: "test_app_id",
		Endpoint: oauth2.Endpoint{
			AuthURL:  testServer.URL + "/auth",
			TokenURL: testServer.URL + "/token",
		},
	}

	// 创建一个过期的 token
	expiredToken := &oauth2.Token{
		AccessToken:  "expired_access_token",
		RefreshToken: "test_refresh_token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Hour), // 1小时前过期
	}

	tokenSource := &WeChatTokenSource{
		ctx:             context.Background(),
		config:          config,
		token:           expiredToken,
		refreshToken:    "test_refresh_token",
		refreshEndpoint: testServer.URL, // 使用测试服务器
	}

	// 并发测试：同时从多个 goroutine 请求 token
	const numGoroutines = 10
	var wg sync.WaitGroup
	var results []*oauth2.Token
	var resultsMutex sync.Mutex
	var errors []error
	var errorsMutex sync.Mutex

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			token, err := tokenSource.Token()

			if err != nil {
				errorsMutex.Lock()
				errors = append(errors, err)
				errorsMutex.Unlock()
				return
			}

			resultsMutex.Lock()
			results = append(results, token)
			resultsMutex.Unlock()
		}(i)
	}

	wg.Wait()

	// 验证结果
	if len(errors) > 0 {
		t.Fatalf("Got errors from concurrent Token() calls: %v", errors)
	}

	if len(results) != numGoroutines {
		t.Fatalf("Expected %d results, got %d", numGoroutines, len(results))
	}

	// 验证所有 goroutine 都获得了有效的 token
	for i, token := range results {
		if token == nil {
			t.Errorf("Result %d: token is nil", i)
			continue
		}
		if token.AccessToken == "" {
			t.Errorf("Result %d: access token is empty", i)
		}
		if !token.Valid() {
			t.Errorf("Result %d: token is invalid", i)
		}
	}

	// 最重要的验证：应该只进行了一次刷新调用（singleflight 的作用）
	refreshMutex.Lock()
	actualRefreshCount := refreshCallCount
	refreshMutex.Unlock()

	if actualRefreshCount != 1 {
		t.Errorf("Expected exactly 1 refresh call due to singleflight, but got %d", actualRefreshCount)
	}

	// 验证所有 token 都是相同的（因为来自同一次刷新）
	firstToken := results[0]
	for i, token := range results[1:] {
		if token.AccessToken != firstToken.AccessToken {
			t.Errorf("Result %d: access token mismatch, expected %s, got %s",
				i+1, firstToken.AccessToken, token.AccessToken)
		}
	}
}

func TestWeChatTokenSourceSequentialRefresh(t *testing.T) {
	// 测试顺序刷新时的正确行为
	refreshCallCount := 0

	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCallCount++
		response := `{
			"access_token": "access_token_` + fmt.Sprintf("%d", refreshCallCount) + `",
			"expires_in": 7200,
			"refresh_token": "refresh_token_` + fmt.Sprintf("%d", refreshCallCount) + `",
			"openid": "test_openid",
			"scope": "snsapi_userinfo"
		}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(response))
	}))
	defer testServer.Close()

	config := &oauth2.Config{
		ClientID: "test_app_id",
		Endpoint: oauth2.Endpoint{
			AuthURL:  testServer.URL + "/auth",
			TokenURL: testServer.URL + "/token",
		},
	}

	// 创建一个过期的 token
	expiredToken := &oauth2.Token{
		AccessToken:  "expired_access_token",
		RefreshToken: "test_refresh_token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Hour),
	}

	tokenSource := &WeChatTokenSource{
		ctx:             context.Background(),
		config:          config,
		token:           expiredToken,
		refreshToken:    "test_refresh_token",
		refreshEndpoint: testServer.URL, // 使用测试服务器
	}

	// 第一次刷新
	token1, err := tokenSource.Token()
	if err != nil {
		t.Fatalf("First refresh failed: %v", err)
	}

	// 模拟 token 过期
	tokenSource.mu.Lock()
	tokenSource.token.Expiry = time.Now().Add(-time.Hour)
	tokenSource.mu.Unlock()

	// 第二次刷新
	token2, err := tokenSource.Token()
	if err != nil {
		t.Fatalf("Second refresh failed: %v", err)
	}

	// 验证两次刷新产生了不同的 token
	if token1.AccessToken == token2.AccessToken {
		t.Error("Expected different tokens from sequential refreshes")
	}

	// 验证总共进行了两次刷新调用
	if refreshCallCount != 2 {
		t.Errorf("Expected 2 refresh calls, got %d", refreshCallCount)
	}
}

func TestWeChatTokenRefreshTimeout(t *testing.T) {
	// 创建一个会超时的测试服务器
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 模拟3秒的延迟，会超过我们设置的2秒超时
		time.Sleep(3 * time.Second)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"access_token": "should_not_reach"}`))
	}))
	defer testServer.Close()

	// 创建一个快速超时的context来加速测试
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 创建 WeChatTokenSource
	config := &oauth2.Config{
		ClientID: "test_app_id",
		Endpoint: oauth2.Endpoint{
			AuthURL:  testServer.URL + "/auth",
			TokenURL: testServer.URL + "/token",
		},
	}

	// 创建一个过期的 token
	expiredToken := &oauth2.Token{
		AccessToken:  "expired_access_token",
		RefreshToken: "test_refresh_token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(-time.Hour), // 1小时前过期
	}

	tokenSource := &WeChatTokenSource{
		ctx:             ctx, // 使用快速超时的context
		config:          config,
		token:           expiredToken,
		refreshToken:    "test_refresh_token",
		refreshEndpoint: testServer.URL, // 使用测试服务器
	}

	// 记录开始时间
	start := time.Now()

	// 尝试刷新token，应该在2秒左右超时 (由于context层级，实际会使用较短的超时)
	_, err := tokenSource.Token()

	// 记录结束时间
	elapsed := time.Since(start)

	// 验证错误发生
	if err == nil {
		t.Fatal("Expected timeout error, but got nil")
	}

	// 验证是在合理的时间范围内超时 (1.5-3秒之间，考虑到系统调度等因素)
	if elapsed < 1500*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("Expected timeout around 2 seconds, but took %v", elapsed)
	}

	// 验证错误信息包含相关的上下文
	if !strings.Contains(err.Error(), "context deadline exceeded") && !strings.Contains(err.Error(), "timeout") {
		t.Errorf("Expected timeout-related error, got: %v", err)
	}
}
