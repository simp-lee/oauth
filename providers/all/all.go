package all

// Import this package with a blank import to register all built-in providers.
// Example:
//   import _ "github.com/simp-lee/oauth/providers/all"
//
// This relies on each provider package's init() to call oauth.RegisterProviderCreator.
// If you only need WeChat, import: _ "github.com/simp-lee/oauth/providers/wechat".

import (
	_ "github.com/simp-lee/oauth/providers/wechat"
)
