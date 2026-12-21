package httpreq

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent-tool/internal/vault"
)

func jsonReply(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestSessionLoginLogout(t *testing.T) {
	for _, kind := range []string{vault.Synology, vault.VMware} {
		calls := 0
		c := vault.Credentials{Endpoint: "https://example.invalid", User: "test", Password: "fixture-pass"}
		client := &http.Client{Transport: mockToken(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				if r.Method != "POST" {
					t.Fatal("wrong login method")
				}
				if kind == vault.VMware {
					u, p, ok := r.BasicAuth()
					if !ok || u != c.User || p != c.Password || r.URL.Path != "/api/session" {
						t.Fatal("wrong vCenter login")
					}
					return jsonReply(`"fixture-sid"`), nil
				}
				if r.FormValue("passwd") != c.Password || r.FormValue("method") != "login" || r.URL.RawQuery != "" {
					t.Fatal("bad DSM login")
				}
				return jsonReply(`{"success":true,"data":{"sid":"fixture-sid"}}`), nil
			}
			if kind == vault.VMware && r.Method != "DELETE" || kind == vault.Synology && r.FormValue("method") != "logout" {
				t.Fatal("bad logout")
			}
			return jsonReply("{}"), nil
		})}
		req, _ := http.NewRequest("GET", c.Endpoint+"/data", nil)
		redact, logout, err := loginSession(t.Context(), client, req, kind, c)
		if err != nil {
			t.Fatal(err)
		}
		if req.Header.Get("Cookie") != "id=fixture-sid" && req.Header.Get("vmware-api-session-id") != "fixture-sid" {
			t.Fatal("missing session id")
		}
		if strings.Contains(redact("fixture-pass fixture-sid"), "fixture") {
			t.Fatal("session data exposed")
		}
		logout()
		if calls != 2 {
			t.Fatal("missing logout")
		}
	}
}

func resetGrants() {
	grants.Lock()
	clear(grants.entries)
	grants.Unlock()
}

func TestOAuthGrants(t *testing.T) {
	resetGrants()
	for _, kind := range []string{vault.Bitwarden, vault.OAuth2} {
		c, err := vault.Decode(kind, []byte(map[string]string{
			vault.Bitwarden: `{"access_key_id":"fixture","secret_access_key":"secret"}`,
			vault.OAuth2:    `{"endpoint":"https://example.invalid","token_url":"https://issuer.invalid/token","access_key_id":"fixture","auth":"refresh_token","refresh_token":"test"}`,
		}[kind]))
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		client := &http.Client{Transport: mockToken(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.String() != c.TokenURL || r.FormValue("grant_type") != c.Auth {
				t.Fatal("incorrect grant")
			}
			if kind == vault.Bitwarden && r.FormValue("scope") != "api.organization" || kind == vault.OAuth2 && r.FormValue("refresh_token") != "test" {
				t.Fatal("invalid grant parameters")
			}
			return jsonReply(`{"access_token":"fixture-access","token_type":"Bearer","expires_in":1800}`), nil
		})}
		for range 2 {
			token, err := accessToken(t.Context(), client, kind, c, "")
			if err != nil || token != "fixture-access" {
				t.Fatal("token unavailable", err)
			}
		}
		if calls != 1 {
			t.Fatal("token not reused")
		}
	}
}

func TestTokenPathAndDAV(t *testing.T) {
	for _, kind := range []string{vault.Telegram, vault.API} {
		c := vault.Credentials{Endpoint: "https://api.telegram.org", Token: "123:fixture", Auth: "path_token"}
		path := "/getMe"
		if kind == vault.API {
			path = "/bot{token}/getMe"
		}
		req, _ := http.NewRequest("GET", c.Endpoint+path, nil)
		redact, err := signProfile(t.Context(), req, kind, c, "", time.Now())
		if err != nil || req.URL.RequestURI() != "/bot123:fixture/getMe" || strings.Contains(redact(req.URL.String()), "fixture") {
			t.Fatal("invalid token insertion or redaction", err)
		}
	}
	req, _ := http.NewRequest("MOVE", "https://example.invalid/src", nil)
	req.Header.Set("Destination", "https://elsewhere.invalid/dst")
	if checkDAV(req, "https://example.invalid") == nil {
		t.Fatal("cross-origin move accepted")
	}
	req.Header.Set("Destination", "https://example.invalid/dst")
	if checkDAV(req, "https://example.invalid") != nil || req.Header.Get("Overwrite") != "F" {
		t.Fatal("invalid move defaults")
	}
}

func TestWebDAVVaultRequest(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "vault.sqlite"))
	input := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(input, []byte(`{"endpoint":"https://example.invalid:8443","user":"fixture","password":"sample-only"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.RunCLI(t.Context(), []string{"put", "webdav", "reports", "--input", input}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("PROPFIND", "https://example.invalid:8443/docs", nil)
	args := HTTPReqInput{ProfileKind: "webdav", ConnectionProfile: "reports"}
	c, err := vault.Resolve(t.Context(), vault.WebDAV, "reports")
	if err != nil {
		t.Fatal(err)
	}
	redact, _, err := authorizeProfile(t.Context(), req, args, &http.Client{}, c)
	if err != nil {
		t.Fatal(err)
	}
	user, pass, ok := req.BasicAuth()
	if !ok || user != "fixture" || pass != "sample-only" || req.Header.Get("Depth") != "1" || strings.Contains(redact(pass), pass) {
		t.Fatal("invalid DAV authorization")
	}
}

func TestRotatingGrant(t *testing.T) {
	resetGrants()
	dir := t.TempDir()
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "vault.sqlite"))
	f := filepath.Join(dir, "input.json")
	if err := os.WriteFile(f, []byte(`{"endpoint":"https://example.invalid","token_url":"https://issuer.invalid/rotation","access_key_id":"fixture","refresh_token":"original","auth":"refresh_token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.RunCLI(t.Context(), []string{"put", "oauth2", "rotating", "--input", f, "--tag", "keep"}); err != nil {
		t.Fatal(err)
	}
	c, err := vault.Resolve(t.Context(), vault.OAuth2, "rotating")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: mockToken(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return jsonReply(`{"access_token":"first","refresh_token":"rotated","expires_in":30}`), nil
		}
		if r.FormValue("refresh_token") != "rotated" {
			t.Fatal("refresh rotation was lost")
		}
		return jsonReply(`{"access_token":"next","expires_in":30}`), nil
	})}
	token, err := accessToken(t.Context(), client, vault.OAuth2, c, "rotating")
	if err != nil || token != "first" {
		t.Fatal("first grant failed")
	}
	if err := vault.RotateRefreshToken(t.Context(), "rotating", c, "stale"); err == nil {
		t.Fatal("stale rotation overwrote profile")
	}
	resetGrants()
	c, err = vault.Resolve(t.Context(), vault.OAuth2, "rotating")
	if err != nil || c.RefreshToken != "rotated" {
		t.Fatal("rotation was not persisted", err)
	}
	store, err := vault.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	profiles, err := store.Profiles(t.Context(), vault.OAuth2, false)
	if err != nil || len(profiles) != 1 || profiles[0].Revision != 2 || len(profiles[0].Tags) != 1 || profiles[0].Tags[0] != "keep" {
		t.Fatal("profile metadata or revision mismatch")
	}
	token, err = accessToken(t.Context(), client, vault.OAuth2, c, "rotating")
	if err != nil || token != "next" {
		t.Fatal("token refresh failed")
	}
}
