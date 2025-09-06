package main

import (
	"fmt"
	"log"

	oauth "github.com/simp-lee/oauth"
)

func main() {
	// 简化后的配置 - 只需提供EncryptionKey即启用加密
	config := &oauth.Config{
		BaseURL:       "http://localhost:8080",
		CallbackPath:  "/auth/callback",
		EnablePKCE:    true,                                        // PKCE增强安全
		EncryptionKey: "test-key-12345678901234567890123456789012", // 提供key即启用加密
	}

	// 验证配置
	if err := config.Validate(); err != nil {
		log.Fatalf("Config validation failed: %v", err)
	}

	// 创建服务
	svc, err := oauth.NewService(config)
	if err != nil {
		log.Fatalf("Failed to create service: %v", err)
	}
	defer svc.Close()

	// 测试基本功能
	fmt.Println("✅ Service created successfully")
	fmt.Printf("✅ Encryption enabled: %v\n", svc.IsEncryptionEnabled())
	fmt.Printf("✅ Providers count: %d\n", len(svc.ListProviders()))

	// 测试加密
	encryption := svc.GetTokenEncryption()
	testToken := "test-access-token"
	encrypted, err := encryption.Encrypt(testToken)
	if err != nil {
		log.Fatalf("Encryption failed: %v", err)
	}
	fmt.Printf("✅ Token encrypted with version prefix: %s\n", encrypted[:8])

	decrypted, err := encryption.Decrypt(encrypted)
	if err != nil {
		log.Fatalf("Decryption failed: %v", err)
	}
	if decrypted != testToken {
		log.Fatalf("Decryption mismatch: expected %s, got %s", testToken, decrypted)
	}
	fmt.Println("✅ Token decryption successful")

	fmt.Println("\n🎉 All optimizations working correctly!")
}
