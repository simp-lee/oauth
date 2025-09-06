package providers

import (
	"context"
	"fmt"
	"strings"

	oauth "github.com/simp-lee/oauth"
)

// CreateProvider creates a provider instance from config
func CreateProvider(ctx context.Context, config oauth.ProviderConfig) (oauth.Provider, error) {
	switch strings.ToLower(config.Type) {
	case "google":
		return NewGoogleProvider(ctx, config)
	case "github":
		return NewGitHubProvider(ctx, config)
	case "oidc", "generic-oidc":
		return NewOIDCProvider(ctx, config)
	case "wechat-h5":
		return NewWeChatH5Provider(ctx, config)
	case "wechat-web":
		return NewWeChatWebProvider(ctx, config)
	default:
		return nil, fmt.Errorf("unsupported provider type: %s (supported: google, github, oidc, wechat-h5, wechat-web)", config.Type)
	}
}
