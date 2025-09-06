# Unified Strict Encryption Mode Example

This example demonstrates the improved encryption logic in the OAuth library with unified strict validation that eliminates cognitive overhead and ambiguous states.

## Problem Addressed

Previously, the library had two different decryption methods:
- `Decrypt()` - Compatible mode that tolerated unencrypted input
- `StrictDecrypt()` - Strict mode that required encrypted input

This created:
1. **Cognitive Overhead**: Developers needed to choose between two methods
2. **Ambiguous States**: "Try + tolerate failure" pattern was unclear
3. **Complex API**: Two methods for essentially the same operation

## Solution: Unified Strict Encryption

The new implementation simplifies to a single, always-strict approach:

### Simplified TokenEncryption Interface:
```go
type TokenEncryption interface {
    Encrypt(plaintext string) (string, error)
    Decrypt(ciphertext string) (string, error)  // Always strict
}
```

### Benefits of Unified Approach:

1. **✓ Single Method**: Only `Decrypt()` - no choice paralysis
2. **✓ Always Strict**: No ambiguous states or unexpected behavior  
3. **✓ Simpler API**: Reduced cognitive load
4. **✓ Data Integrity**: Enforces encryption by design
5. **✓ Clear Errors**: Failed decryption gives clear error messages
6. **✓ Predictable**: Same behavior everywhere

## Usage

```go
// Create service with encryption
service, _ := oauth.NewService(&oauth.Config{
    EncryptionKey: "your-32-char-encryption-key!",
})

// Tokens from CompleteAuth() are encrypted
user, _ := service.CompleteAuth(ctx, params)

// Single, unified decryption method
err := user.DecryptSensitiveFields(service.GetTokenEncryption())
if err != nil {
    // Clear error if token is not properly encrypted
    log.Printf("Token decryption failed: %v", err)
}
```

## Design Philosophy

This follows Go's principle of **"There should be one obvious way to do it"**:
- Before: Two methods with different behaviors
- After: One method with consistent, strict behavior

## Run the Example

```bash
cd examples/strict-encryption
go run main.go
```

The example demonstrates:
- Successful encryption/decryption with proper tokens
- Unified strict mode rejecting unencrypted tokens
- Clear error messages for debugging
- Benefits of the simplified API
