package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/simp-lee/oauth/sessionstore"
	"golang.org/x/oauth2"
)

// Test helper functions and mocks

// mockEncryption provides a simple test encryption implementation
type mockEncryption struct{}

func (m *mockEncryption) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString([]byte(plaintext)), nil
}

func (m *mockEncryption) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if len(ciphertext) < 7 || ciphertext[:7] != "enc:v1:" {
		return ciphertext, nil // not encrypted
	}
	data, err := base64.StdEncoding.DecodeString(ciphertext[7:])
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// mockProvider implements Provider interface for testing
type mockProvider struct {
	name         string
	config       *oauth2.Config
	userResponse *User
	userError    error
}

func newMockProvider(name string) *mockProvider {
	return &mockProvider{
		name: name,
		config: &oauth2.Config{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://example.com/auth",
				TokenURL: "https://example.com/token",
			},
			RedirectURL: "http://localhost:8080/auth/callback",
			Scopes:      []string{"openid", "profile"},
		},
	}
}

func (m *mockProvider) Name() string                 { return m.name }
func (m *mockProvider) OAuth2Config() *oauth2.Config { return m.config }
func (m *mockProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	return m.config.AuthCodeURL(state, opts...)
}
func (m *mockProvider) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	return oauth2.StaticTokenSource(token)
}
func (m *mockProvider) FetchUser(ctx context.Context, token *oauth2.Token) (*User, error) {
	if m.userError != nil {
		return nil, m.userError
	}
	if m.userResponse != nil {
		return m.userResponse, nil
	}
	return &User{
		Provider: m.name,
		UserID:   "test-user-id",
		Email:    "test@example.com",
		Name:     "Test User",
		Token:    token,
	}, nil
}
func (m *mockProvider) OIDCProvider() *oidc.Provider { return nil }
func (m *mockProvider) ValidateIDToken(ctx context.Context, idToken string) (*oidc.IDToken, error) {
	return nil, nil
}

// newTestService creates a service instance for testing
func newTestService(t *testing.T, opts ...func(*Config)) *Service {
	t.Helper()

	config := &Config{
		BaseURL:       "http://localhost:8080",
		CallbackPath:  "/auth/callback",
		StateTimeout:  10 * time.Minute,
		HTTPTimeout:   30 * time.Second,
		EncryptionKey: "test-encryption-key-for-testing",
	}

	for _, opt := range opts {
		opt(config)
	}

	tempStorage := sessionstore.NewMemory()

	service, err := NewService(config, tempStorage)
	if err != nil {
		t.Fatalf("Failed to create test service: %v", err)
	}

	return service
}

// createTestToken creates a test OAuth2 token
func createTestToken(extra map[string]interface{}) *oauth2.Token {
	token := &oauth2.Token{
		AccessToken:  "test-access-token",
		RefreshToken: "test-refresh-token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}

	if extra != nil {
		token = token.WithExtra(extra)
	}

	return token
}

// createTestUser creates a test user with optional token extras
func createTestUser(provider, userID string, tokenExtras map[string]interface{}) *User {
	return &User{
		Provider: provider,
		UserID:   userID,
		Email:    "test@example.com",
		Name:     "Test User",
		Token:    createTestToken(tokenExtras),
	}
}

// generateRandomState generates a random state string for testing
func generateRandomState() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

// assertTokenFieldsMatch verifies that two tokens have matching sensitive fields
func assertTokenFieldsMatch(t *testing.T, expected, actual *oauth2.Token, fieldName string) {
	t.Helper()

	expectedValue := getTokenExtraField(expected, fieldName)
	actualValue := getTokenExtraField(actual, fieldName)

	if expectedValue != actualValue {
		t.Errorf("Token field %s mismatch: expected %v, got %v", fieldName, expectedValue, actualValue)
	}
}

// getTokenExtraField safely extracts extra field from token
func getTokenExtraField(token *oauth2.Token, field string) interface{} {
	if token == nil {
		return nil
	}
	extra := token.Extra(field)
	return extra
}

// httpTestServer creates a test HTTP server for OAuth callbacks
func httpTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

// testErrorHandler captures errors for testing
type testErrorHandler struct {
	errors []error
}

func (h *testErrorHandler) HandleError(err error) {
	h.errors = append(h.errors, err)
}

func (h *testErrorHandler) LastError() error {
	if len(h.errors) == 0 {
		return nil
	}
	return h.errors[len(h.errors)-1]
}

func (h *testErrorHandler) ErrorCount() int {
	return len(h.errors)
}

func (h *testErrorHandler) Reset() {
	h.errors = nil
}

// skipIfShort skips the test if testing.Short() is true
func skipIfShort(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping test in short mode")
	}
}

// mustParseURL parses URL and panics on error (for test setup)
func mustParseURL(rawURL string) *url.URL {
	u, err := url.Parse(rawURL)
	if err != nil {
		panic(fmt.Sprintf("Failed to parse URL %s: %v", rawURL, err))
	}
	return u
}

// waitForCondition waits for a condition to be true with timeout
func waitForCondition(t *testing.T, condition func() bool, timeout time.Duration, message string) {
	t.Helper()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-timer.C:
			t.Fatalf("Timeout waiting for condition: %s", message)
		case <-ticker.C:
			if condition() {
				return
			}
		}
	}
}
