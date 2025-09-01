package oauth

import (
	"context"
	"net/url"
)

// Session needs to be implemented as part of the provider package.
// It will be marshaled and persisted between requests to "tie"
// the start and the end of the authorization process with a
// 3rd party provider.
// Inspired by goth.Session interface but with url.Values parameter type.
type Session interface {
	// GetAuthURL returns the URL for the authentication end-point for the provider.
	GetAuthURL() (string, error)

	// Authorize should validate the data from the provider and return an access token
	// that can be stored for later access to the provider.
	Authorize(ctx context.Context, provider Provider, params url.Values) (string, error)

	// Marshal serializes the session to a string that can be persisted and later
	// reconstructed via Provider.UnmarshalSession.
	Marshal() string
}
