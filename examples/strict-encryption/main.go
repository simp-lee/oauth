package main

import (
	"fmt"
	"log"
	"time"

	"github.com/simp-lee/oauth"
	"golang.org/x/oauth2"
)

func main() {
	fmt.Println("=== OAuth Strict Encryption Mode Demo ===")

	// 创建启用加密的 OAuth 服务
	config := &oauth.Config{
		BaseURL:       "http://localhost:8080",
		EncryptionKey: "demo-encryption-key-32-characters!", // 32 字符的加密密钥
	}

	service, err := oauth.NewService(config)
	if err != nil {
		log.Fatalf("Failed to create OAuth service: %v", err)
	}
	defer service.Close()

	fmt.Printf("✓ OAuth service created with encryption enabled\n")

	// 模拟从 CompleteAuth 获得的加密 token
	originalToken := &oauth2.Token{
		AccessToken:  "original-access-token",
		RefreshToken: "original-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}

	// 创建 User 并加密敏感字段（模拟 CompleteAuth 的行为）
	user := &oauth.User{
		Provider: "demo-provider",
		Token:    originalToken,
	}

	err = user.EncryptSensitiveFields(service.GetTokenEncryption())
	if err != nil {
		log.Fatalf("Failed to encrypt user tokens: %v", err)
	}

	fmt.Printf("✓ Token encrypted. Access token now: %s\n", user.Token.AccessToken[:20]+"...")

	// === 演示严格模式的优势 ===

	fmt.Println("\n=== Strict Encryption Mode Demonstration ===")

	// 1. 测试：已加密的 token 可以成功解密
	decryptedUser := &oauth.User{Token: user.Token}
	err = decryptedUser.DecryptSensitiveFields(service.GetTokenEncryption())
	if err != nil {
		log.Fatalf("Decryption failed for encrypted token: %v", err)
	}
	fmt.Printf("✓ Decryption succeeded for encrypted token\n")
	fmt.Printf("  Decrypted access token: %s\n", decryptedUser.Token.AccessToken)

	// 2. 测试：未加密的 token 会被严格模式拒绝
	plainToken := &oauth2.Token{
		AccessToken:  "plain-access-token",
		RefreshToken: "plain-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}

	plainUser := &oauth.User{Token: plainToken}
	err = plainUser.DecryptSensitiveFields(service.GetTokenEncryption())
	if err != nil {
		fmt.Printf("✓ Strict decryption correctly rejected unencrypted token: %v\n", err)
	} else {
		fmt.Printf("✗ Strict decryption should have failed for unencrypted token\n")
	}

	// === 演示统一严格模式的优势 ===

	fmt.Println("\n=== Unified Strict Mode Benefits ===")

	// 现在所有解密都是严格的，没有模糊状态
	anotherUser := &oauth.User{Token: plainToken}
	err = anotherUser.DecryptSensitiveFields(service.GetTokenEncryption())
	if err != nil {
		fmt.Printf("✓ Unified strict mode correctly rejected unencrypted token\n")
	} else {
		fmt.Printf("✗ Unified strict mode should have rejected unencrypted token\n")
	}

	fmt.Println("\n=== Benefits of Unified Strict Mode ===")
	fmt.Println("1. ✓ Single Decrypt method - no cognitive overhead")
	fmt.Println("2. ✓ Always strict validation - no ambiguous states")
	fmt.Println("3. ✓ Prevents accidental use of unencrypted tokens")
	fmt.Println("4. ✓ Simplifies API - one way to decrypt")
	fmt.Println("5. ✓ Clear error messages for debugging")
	fmt.Println("6. ✓ Enforces data integrity by design")

	fmt.Println("\n=== Demo completed successfully! ===")
}
