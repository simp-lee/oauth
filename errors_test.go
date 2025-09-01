package oauth

import (
	"testing"
)

func TestProviderError(t *testing.T) {
	tests := []struct {
		name     string
		err      *ProviderError
		expected string
	}{
		{
			name: "provider error with code",
			err: &ProviderError{
				Provider: "github",
				Code:     "invalid_request",
				Message:  "The request is missing a required parameter",
			},
			expected: "provider 'github' error [invalid_request]: The request is missing a required parameter",
		},
		{
			name: "provider error without code",
			err: &ProviderError{
				Provider: "google",
				Code:     "",
				Message:  "Authentication failed",
			},
			expected: "provider 'google' error: Authentication failed",
		},
		{
			name: "provider error with empty message",
			err: &ProviderError{
				Provider: "facebook",
				Code:     "unknown_error",
				Message:  "",
			},
			expected: "provider 'facebook' error [unknown_error]: ",
		},
		{
			name: "provider error with all empty fields",
			err: &ProviderError{
				Provider: "",
				Code:     "",
				Message:  "",
			},
			expected: "provider '' error: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.expected {
				t.Errorf("ProviderError.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestNewProviderError(t *testing.T) {
	provider := "github"
	code := "invalid_client"
	message := "Client authentication failed"

	err := NewProviderError(provider, code, message)

	if err.Provider != provider {
		t.Errorf("Provider = %s, want %s", err.Provider, provider)
	}

	if err.Code != code {
		t.Errorf("Code = %s, want %s", err.Code, code)
	}

	if err.Message != message {
		t.Errorf("Message = %s, want %s", err.Message, message)
	}

	expectedErrorMsg := "provider 'github' error [invalid_client]: Client authentication failed"
	if err.Error() != expectedErrorMsg {
		t.Errorf("Error() = %s, want %s", err.Error(), expectedErrorMsg)
	}
}

func TestConfigError(t *testing.T) {
	field := "base_url"
	message := "is required"

	err := NewConfigError(field, message)

	if err.Field != field {
		t.Errorf("Field = %s, want %s", err.Field, field)
	}

	if err.Message != message {
		t.Errorf("Message = %s, want %s", err.Message, message)
	}

	expectedErrorMsg := "config error in field 'base_url': is required"
	if err.Error() != expectedErrorMsg {
		t.Errorf("Error() = %s, want %s", err.Error(), expectedErrorMsg)
	}
}

func TestWellKnownErrors(t *testing.T) {
	// Test that well-known errors have the expected messages
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "ErrProviderNotFound",
			err:  ErrProviderNotFound,
			want: "oauth: provider not found",
		},
		{
			name: "ErrMissingState",
			err:  ErrMissingState,
			want: "oauth: missing state parameter",
		},
		{
			name: "ErrInvalidState",
			err:  ErrInvalidState,
			want: "oauth: invalid or expired state",
		},
		{
			name: "ErrProviderMismatch",
			err:  ErrProviderMismatch,
			want: "oauth: provider mismatch",
		},
		{
			name: "ErrSessionNotFound",
			err:  ErrSessionNotFound,
			want: "oauth: session not found or expired",
		},
		{
			name: "ErrInvalidToken",
			err:  ErrInvalidToken,
			want: "oauth: invalid or expired token",
		},
		{
			name: "ErrMissingCode",
			err:  ErrMissingCode,
			want: "oauth: missing authorization code",
		},
		{
			name: "ErrNoProvidersRegistered",
			err:  ErrNoProvidersRegistered,
			want: "oauth: no providers registered from config",
		},
		{
			name: "ErrDuplicateProviderName",
			err:  ErrDuplicateProviderName,
			want: "oauth: duplicate provider name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error.Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
