package main

import (
	"context"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/simp-lee/oauth"
	"github.com/simp-lee/oauth/providers"
)

// Example: Minimal HTML UI to start login and show authenticated user profile.
func main() {
	cfg := oauth.DefaultConfig("http://localhost:8083")
	cfg.HTTPTimeout = 20 * time.Second

	svc, err := oauth.NewService(cfg)
	if err != nil {
		log.Fatalf("create service: %v", err)
	}
	defer svc.Close()

	// Register WeChat provider
	wechatProvider, err := providers.CreateProvider(context.Background(), oauth.ProviderConfig{
		Name:         "wechat",
		Type:         "wechat",
		ClientID:     getEnv("WECHAT_APP_ID", "your-wechat-app-id"),
		ClientSecret: getEnv("WECHAT_APP_SECRET", "your-wechat-app-secret"),
		Scopes:       []string{"snsapi_login"},
	})
	if err != nil {
		log.Fatalf("create WeChat provider: %v", err)
	}
	if err := svc.RegisterProvider(wechatProvider); err != nil {
		log.Fatalf("register WeChat provider: %v", err)
	}

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		tmpl := `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>OAuth Demo</title>
  <style>
    body { font-family: system-ui, Arial, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 16px; }
    .btn { display:inline-block; background:#1aad19; color:#fff; padding:12px 18px; border-radius:6px; text-decoration:none; }
    .btn:hover { background:#179b16; }
    .card { background:#f7f7f8; padding:16px; border-radius:8px; }
    .muted { color:#666; }
  </style>
</head>
<body>
  <h1>OAuth 2.0 Demo</h1>
  <p class="muted">This demo uses github.com/simp-lee/oauth (WeChat provider).</p>
  <a class="btn" href="/login">🔐 Sign in with WeChat</a>
  <p class="muted">Callback URL: <code>/auth/callback/wechat</code></p>
</body>
</html>`
		t := template.Must(template.New("index").Parse(tmpl))
		_ = t.Execute(w, nil)
	})

	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		url, err := svc.BeginAuth(r.Context(), "wechat")
		if err != nil {
			// Redirect to error page with message
			http.Redirect(w, r, "/error?msg="+urlQuery(err.Error()), http.StatusFound)
			return
		}
		http.Redirect(w, r, url, http.StatusFound)
	})

	http.HandleFunc("/auth/callback/wechat", func(w http.ResponseWriter, r *http.Request) {
		user, err := svc.CompleteAuth(r.Context(), r.URL.Query())
		if err != nil {
			// Redirect to error page with message
			http.Redirect(w, r, "/error?msg="+urlQuery(err.Error()), http.StatusFound)
			return
		}

		// Render a simple profile card + raw JSON
		tmpl := `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Profile</title>
  <style>
    body { font-family: system-ui, Arial, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 16px; }
    .grid { display:grid; grid-template-columns:120px 1fr; gap:16px; align-items:center; }
    .avatar { width:96px; height:96px; border-radius:50%; object-fit:cover; background:#eee; }
    .card { background:#f7f7f8; padding:16px; border-radius:8px; }
    pre { background:#0b1021; color:#c6d0f5; padding:12px; border-radius:8px; overflow:auto; }
    a { color:#0b66d6; }
  </style>
</head>
<body>
  <h1>Welcome 🎉</h1>
  <div class="card">
    <div class="grid">
      <div>
        {{if .AvatarURL}}<img class="avatar" src="{{.AvatarURL}}" alt="avatar" />{{else}}<div class="avatar"></div>{{end}}
      </div>
      <div>
        <div><strong>Name:</strong> {{if .Name}}{{.Name}}{{else}}{{.NickName}}{{end}}</div>
        <div><strong>UserID:</strong> {{.UserID}}</div>
        <div><strong>Provider:</strong> {{.Provider}}</div>
        <div><strong>Email:</strong> {{if .Email}}{{.Email}}{{else}}N/A{{end}}</div>
        <div><strong>Location:</strong> {{if .Location}}{{.Location}}{{else}}N/A{{end}}</div>
        <div><strong>Expires:</strong> {{if .ExpiresAt}}{{.ExpiresAt.Format "2006-01-02 15:04:05"}}{{else}}Never{{end}}</div>
      </div>
    </div>
  </div>

  <h2>Raw JSON</h2>
  <pre id="raw"></pre>
	<p>
		<a href="/">← Back</a>
		&nbsp;&nbsp;
		<a href="/login">🔁 Re-login</a>
	</p>
  <script>
    const raw = {{.Raw}};
    document.getElementById('raw').textContent = JSON.stringify(raw, null, 2);
  </script>
</body>
</html>`

		data := struct {
			*oauth.User
			Raw string
		}{User: user}
		if b, err := json.Marshal(user.RawData); err == nil {
			data.Raw = string(b)
		} else {
			data.Raw = "{}"
		}
		t := template.Must(template.New("profile").Parse(tmpl))
		_ = t.Execute(w, data)
	})

	// Error page
	http.HandleFunc("/error", func(w http.ResponseWriter, r *http.Request) {
		msg := r.URL.Query().Get("msg")
		if msg == "" {
			msg = "Unknown error"
		}
		tmpl := `<!DOCTYPE html>
<html>
<head>
	<meta charset="utf-8" />
	<title>Error</title>
	<style>
		body { font-family: system-ui, Arial, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 16px; }
		.card { background:#fff4f4; border:1px solid #ffd6d6; color:#8a1f1f; padding:16px; border-radius:8px; }
		.btn { display:inline-block; background:#0b66d6; color:#fff; padding:10px 14px; border-radius:6px; text-decoration:none; }
		.links a { margin-right: 12px; }
		pre { background:#0b1021; color:#c6d0f5; padding:12px; border-radius:8px; overflow:auto; }
	</style>
	<meta http-equiv="refresh" content="">
	</head>
<body>
	<h1>Something went wrong</h1>
	<div class="card">
		<p><strong>Error:</strong></p>
		<pre>` + template.HTMLEscapeString(msg) + `</pre>
	</div>
	<p class="links">
		<a class="btn" href="/login">Try again</a>
		<a href="/">← Back to Home</a>
	</p>
</body>
</html>`
		t := template.Must(template.New("error").Parse(tmpl))
		_ = t.Execute(w, nil)
	})

	log.Println("Server listening on :8083")
	log.Fatal(http.ListenAndServe(":8083", nil))
}

// urlQuery safely encodes a string for use in query string values.
func urlQuery(s string) string {
	return url.QueryEscape(s)
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
