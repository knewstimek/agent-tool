package mysql

import (
	"agent-tool/internal/vault"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMongoCommands(t *testing.T) {
	for _, tc := range []struct {
		q        string
		exec, ok bool
	}{
		{`{"find":"books","filter":{"x":{"$gt":1}}}`, false, true},
		{`{"aggregate":"books","pipeline":[{"$merge":"totals"}]}`, false, false},
		{`{"aggregate":"books","pipeline":[{"$match":{"year":2026}}]}`, false, true},
		{`{"insert":"books","documents":[{"x":1}]}`, false, false},
		{`{"insert":"books","documents":[{"x":1}]}`, true, true},
		{`{"ping":1,"$db":"other"}`, false, false},
	} {
		_, _, err := mongoCommand(SQLInput{Query: tc.q, Exec: tc.exec})
		if (err == nil) != tc.ok {
			t.Fatal(tc.q, err)
		}
	}
}

func TestDatabaseErrorNamesCause(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	dir := t.TempDir()
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "profiles.sqlite"))
	f := filepath.Join(dir, "input.json")
	if err := os.WriteFile(f, []byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"user":"fixture","password":"fixture","database":"test","tls":false}`, port)), 0600); err != nil {
		t.Fatal(err)
	}
	for kind, query := range map[string]string{"mongodb": `{"ping":1}`, "postgres": "SELECT 1"} {
		if err := vault.RunCLI(t.Context(), []string{"put", kind, "closed", "--input", f}); err != nil {
			t.Fatal(err)
		}
		res, _, _ := handleSQL(t.Context(), nil, SQLInput{ProfileKind: kind, ConnectionProfile: "closed", Query: query, TimeoutSec: 2})
		text := res.Content[0].(*mcp.TextContent).Text
		t.Log(text)
		if !res.IsError || !strings.Contains(text, " failed: ") || strings.Contains(text, "127.0.0.1") {
			t.Error(kind, text)
		}
	}
}

func TestStoredRoute(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "profiles.sqlite"))
	t.Setenv("AGENT_TOOL_CONNECTION_PROFILE_FILE", filepath.Join(dir, "absent.json"))
	f := filepath.Join(dir, "input.json")
	if err := os.WriteFile(f, []byte(`{"host":"127.0.0.1","user":"fixture","password":"fixture","database":"test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	put := func(kind string) {
		if err := vault.RunCLI(t.Context(), []string{"put", kind, "reports", "--input", f, "--ssh-profile", "missing-gateway"}); err != nil {
			t.Fatal(err)
		}
	}
	put("mongodb")
	check := func(route, want string) {
		res, _, _ := handleSQL(t.Context(), nil, SQLInput{ConnectionProfile: "reports", Query: `{"ping":1}`, SSHProfile: route, TimeoutSec: 2})
		if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, want) {
			t.Fatal(res.Content[0])
		}
	}
	check("", "SSH profile unavailable")
	check("conflict", "conflicts")
	put("postgres")
	check("", "ambiguous")
}
