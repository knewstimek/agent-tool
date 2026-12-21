package httpreq

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"agent-tool/internal/vault"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func davMethod(method string) bool {
	switch method {
	case "PROPFIND", "MKCOL", "COPY", "MOVE":
		return true
	}
	return false
}

func checkDAV(req *http.Request, endpoint string) error {
	if req.Method == "PROPFIND" && req.Header.Get("Depth") == "" {
		req.Header.Set("Depth", "1")
	}
	dest := req.Header.Get("Destination")
	if req.Method == "COPY" || req.Method == "MOVE" || dest != "" {
		u, err := url.Parse(dest)
		if err != nil || u.User != nil || u.Scheme+"://"+u.Host != endpoint || u.Fragment != "" {
			return fmt.Errorf("WebDAV needs an absolute Destination on the same origin")
		}
		if req.Header.Get("Overwrite") == "" {
			req.Header.Set("Overwrite", "F")
		}
	}
	return nil
}

func tokenVariants(token string) []string {
	return []string{token, url.PathEscape(token), url.QueryEscape(token)}
}

var botMethod = regexp.MustCompile(`^/[A-Za-z][A-Za-z0-9_]*$`)

func addPathToken(req *http.Request, kind, token string) error {
	u := req.URL
	if kind == vault.Telegram {
		if !botMethod.MatchString(u.Path) {
			return fmt.Errorf("supply only the Telegram method path, for example /getMe")
		}
		u.Path = "/bot" + token + u.Path
		u.RawPath = ""
		return nil
	}
	if strings.Count(u.Path, "{token}") != 1 {
		return fmt.Errorf("include one {token} placeholder in the URL path")
	}
	path := strings.Replace(u.Path, "{token}", token, 1)
	escaped := strings.ReplaceAll(strings.ReplaceAll(u.EscapedPath(), "%7Btoken%7D", "{token}"), "%7btoken%7d", "{token}")
	if !strings.Contains(escaped, "{token}") {
		return fmt.Errorf("invalid token placeholder")
	}
	u.Path, u.RawPath = path, strings.Replace(escaped, "{token}", url.PathEscape(token), 1)
	return nil
}

type grantEntry struct {
	mu          sync.Mutex
	token       *oauth2.Token
	pendingFrom string
	users       int
}

var grants = struct {
	sync.Mutex
	entries map[[32]byte]*grantEntry
}{entries: make(map[[32]byte]*grantEntry)}

func grantKey(kind, profile string, c vault.Credentials) [32]byte {
	if profile != "" && c.Auth == "refresh_token" {
		c.RefreshToken = ""
	}
	raw, _ := json.Marshal([]any{kind, profile, c})
	key := sha256.Sum256(raw)
	clear(raw)
	return key
}

func (entry *grantEntry) persist(ctx context.Context, profile string, c vault.Credentials) error {
	if entry.pendingFrom == "" {
		return nil
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := vault.RotateRefreshToken(save, profile, c, entry.token.RefreshToken); err != nil {
		return fmt.Errorf("cannot save rotated OAuth token; check vault access and profile revision before retrying")
	}
	entry.pendingFrom = ""
	return nil
}

func grantToken(ctx context.Context, kind string, c vault.Credentials, profile string) (string, error) {
	key := grantKey(kind, profile, c)
	grants.Lock()
	entry := grants.entries[key]
	if entry == nil {
		entry = &grantEntry{}
		if len(grants.entries) >= 128 {
			for k, candidate := range grants.entries {
				if candidate.users == 0 && candidate.pendingFrom == "" {
					delete(grants.entries, k)
					break
				}
			}
			if len(grants.entries) >= 128 {
				grants.Unlock()
				return "", fmt.Errorf("OAuth cache busy; retry after pending requests finish")
			}
		}
		grants.entries[key] = entry
	}
	entry.users++
	grants.Unlock()
	defer func() { grants.Lock(); entry.users--; grants.Unlock() }()
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if c.Auth == "refresh_token" && profile != "" {
		// Another call may have rotated the credential while this call waited.
		current, err := vault.Resolve(ctx, kind, profile)
		if err != nil || grantKey(kind, profile, current) != key {
			return "", fmt.Errorf("OAuth profile changed; retry")
		}
		c = current
		if entry.pendingFrom != "" {
			if entry.pendingFrom == c.RefreshToken {
				if err := entry.persist(ctx, profile, c); err != nil {
					return "", err
				}
				c.RefreshToken = entry.token.RefreshToken
			} else {
				entry.pendingFrom = ""
			}
		}
		if entry.token != nil && entry.token.RefreshToken != c.RefreshToken {
			entry.token = nil
		}
	}
	if entry.token.Valid() && !entry.token.Expiry.IsZero() {
		return entry.token.AccessToken, nil
	}
	style := oauth2.AuthStyleAutoDetect
	if kind == vault.Bitwarden {
		style = oauth2.AuthStyleInParams
	}
	var source oauth2.TokenSource
	if c.Auth == "refresh_token" {
		refresh := c.RefreshToken
		if entry.token != nil && entry.token.RefreshToken != "" {
			refresh = entry.token.RefreshToken
		}
		cfg := oauth2.Config{ClientID: c.AccessKeyID, ClientSecret: c.SecretAccessKey, Endpoint: oauth2.Endpoint{TokenURL: c.TokenURL, AuthStyle: style}}
		source = cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: refresh})
	} else {
		cfg := clientcredentials.Config{ClientID: c.AccessKeyID, ClientSecret: c.SecretAccessKey, TokenURL: c.TokenURL, Scopes: strings.Fields(c.Scope), AuthStyle: style}
		source = cfg.TokenSource(ctx)
	}
	tok, err := source.Token()
	if err != nil || !tok.Valid() || !strings.EqualFold(tok.Type(), "Bearer") {
		return "", fmt.Errorf("OAuth grant failed; check issuer, credentials and grant")
	}
	entry.token = tok
	if c.Auth == "refresh_token" && tok.RefreshToken != "" && tok.RefreshToken != c.RefreshToken {
		entry.pendingFrom = c.RefreshToken
		if err := entry.persist(ctx, profile, c); err != nil {
			return "", err
		}
	}
	return tok.AccessToken, nil
}

func loginSession(ctx context.Context, client *http.Client, req *http.Request, kind string, c vault.Credentials) (func(string) string, func(), error) {
	isVM := kind == vault.VMware
	endpoint := c.Endpoint + "/api/session"
	var body io.Reader
	if !isVM {
		endpoint = c.Endpoint + "/webapi/entry.cgi"
		body = strings.NewReader(url.Values{"api": {"SYNO.API.Auth"}, "version": {"6"}, "method": {"login"}, "account": {c.User}, "passwd": {c.Password}, "session": {"AgentTool"}, "format": {"sid"}}.Encode())
	}
	login, err := http.NewRequestWithContext(ctx, "POST", endpoint, body)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid session endpoint")
	}
	if isVM {
		login.SetBasicAuth(c.User, c.Password)
	} else {
		login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(login)
	failed := fmt.Errorf("session login failed; check endpoint, credentials and authentication requirements")
	if err != nil {
		return nil, nil, failed
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, nil, failed
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64<<10))
	var sid string
	if isVM {
		if dec.Decode(&sid) != nil || sid == "" || !httpguts.ValidHeaderFieldValue(sid) {
			return nil, nil, failed
		}
		req.Header.Set("vmware-api-session-id", sid)
	} else {
		var reply struct {
			Success bool
			Data    struct{ SID string }
		}
		if dec.Decode(&reply) != nil || !reply.Success {
			return nil, nil, failed
		}
		sid = reply.Data.SID
		cookie := &http.Cookie{Name: "id", Value: sid}
		if sid == "" || cookie.Valid() != nil {
			return nil, nil, failed
		}
		req.AddCookie(cookie)
	}
	logout := func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		method := "DELETE"
		var form io.Reader
		if !isVM {
			method = "POST"
			form = strings.NewReader("api=SYNO.API.Auth&version=6&method=logout&session=AgentTool")
		}
		end, err := http.NewRequestWithContext(closeCtx, method, endpoint, form)
		if err != nil {
			return
		}
		if isVM {
			end.Header.Set("vmware-api-session-id", sid)
		} else {
			end.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			end.AddCookie(&http.Cookie{Name: "id", Value: sid})
		}
		if res, err := client.Do(end); err == nil {
			res.Body.Close()
		}
	}
	secrets := append(tokenVariants(sid), c.Password, strings.TrimPrefix(login.Header.Get("Authorization"), "Basic "))
	return func(s string) string {
		for _, secret := range secrets {
			if secret != "" {
				s = strings.ReplaceAll(s, secret, "[redacted]")
			}
		}
		return s
	}, logout, nil
}
