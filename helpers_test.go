package oauth

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestHelperFunctions(t *testing.T) {
	t.Run("generateRandomState", func(t *testing.T) {
		state1 := generateRandomState()
		state2 := generateRandomState()

		if state1 == "" {
			t.Error("Expected non-empty state")
		}

		if state2 == "" {
			t.Error("Expected non-empty state")
		}

		if state1 == state2 {
			t.Error("Expected different states on multiple calls")
		}

		// State should be reasonable length
		if len(state1) < 10 {
			t.Error("Expected state to be at least 10 characters long")
		}
	})

	t.Run("assertTokenFieldsMatch", func(t *testing.T) {
		// This function appears to be a test helper, let's test it
		token1 := createTestToken(map[string]interface{}{
			"test_field": "test_value",
		})

		token2 := createTestToken(map[string]interface{}{
			"test_field": "test_value",
		})

		// Should not panic with matching tokens
		assertTokenFieldsMatch(t, token1, token2, "test_field")

		// Test with different values - this should fail the test, so we can't test it directly
		// But we can verify the function exists and runs
	})

	t.Run("getTokenExtraField", func(t *testing.T) {
		token := createTestToken(map[string]interface{}{
			"custom_field": "custom_value",
			"numeric":      123,
			"boolean":      true,
		})

		// Test string field
		value := getTokenExtraField(token, "custom_field")
		if value != "custom_value" {
			t.Errorf("Expected 'custom_value', got %v", value)
		}

		// Test numeric field
		numValue := getTokenExtraField(token, "numeric")
		if numValue != 123 {
			t.Errorf("Expected 123, got %v", numValue)
		}

		// Test boolean field
		boolValue := getTokenExtraField(token, "boolean")
		if boolValue != true {
			t.Errorf("Expected true, got %v", boolValue)
		}

		// Test non-existent field
		nilValue := getTokenExtraField(token, "non_existent")
		if nilValue != nil {
			t.Errorf("Expected nil for non-existent field, got %v", nilValue)
		}
	})

	t.Run("mustParseURL", func(t *testing.T) {
		// Test valid URL
		validURL := "https://example.com/path?param=value"
		parsed := mustParseURL(validURL)

		if parsed.Scheme != "https" {
			t.Errorf("Expected scheme 'https', got %s", parsed.Scheme)
		}

		if parsed.Host != "example.com" {
			t.Errorf("Expected host 'example.com', got %s", parsed.Host)
		}

		if parsed.Path != "/path" {
			t.Errorf("Expected path '/path', got %s", parsed.Path)
		}

		if parsed.Query().Get("param") != "value" {
			t.Errorf("Expected param 'value', got %s", parsed.Query().Get("param"))
		}
	})

	t.Run("waitForCondition", func(t *testing.T) {
		// Test condition that becomes true
		counter := 0
		condition := func() bool {
			counter++
			return counter >= 3
		}

		// Should succeed when condition becomes true
		waitForCondition(t, condition, 100*time.Millisecond, "counter should reach 3")

		// Test condition that stays false (we can't test this directly as it would fail the test)
		// But we can at least verify the function signature is correct
	})
}

func TestTestErrorHandler(t *testing.T) {
	t.Run("error handling", func(t *testing.T) {
		handler := &testErrorHandler{}

		// Test initial state
		if handler.LastError() != nil {
			t.Error("Expected no initial error")
		}

		if handler.ErrorCount() != 0 {
			t.Error("Expected zero initial error count")
		}

		// Test error handling
		testErr := errors.New("test error")
		handler.HandleError(testErr)

		if handler.LastError() != testErr {
			t.Error("Expected last error to match")
		}

		if handler.ErrorCount() != 1 {
			t.Error("Expected error count to be 1")
		}

		// Test multiple errors
		testErr2 := errors.New("test error 2")
		handler.HandleError(testErr2)

		if handler.LastError() != testErr2 {
			t.Error("Expected last error to be the latest one")
		}

		if handler.ErrorCount() != 2 {
			t.Error("Expected error count to be 2")
		}

		// Test reset
		handler.Reset()

		if handler.LastError() != nil {
			t.Error("Expected no error after reset")
		}

		if handler.ErrorCount() != 0 {
			t.Error("Expected zero error count after reset")
		}
	})
}

func TestHTTPTestServer(t *testing.T) {
	t.Run("test server creation", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/test" {
				w.Write([]byte("test response"))
			} else {
				w.Write([]byte("default response"))
			}
		})

		server := httpTestServer(t, handler)
		defer server.Close()

		if server == nil {
			t.Error("Expected server to be created")
			return
		}

		if server.URL == "" {
			t.Error("Expected server URL to be set")
		}

		// Parse URL to ensure it's valid
		_, err := url.Parse(server.URL)
		if err != nil {
			t.Errorf("Expected valid server URL, got parse error: %v", err)
		}
	})
}
