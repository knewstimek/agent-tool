package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestServerFlags(t *testing.T) {
	for _, c := range []struct {
		command string
		args    []string
		want    string
	}{
		{"C:/bin/agent-tool.exe", []string{"--profile", "core+copy"}, "--profile core+copy"},
		{"/usr/bin/agent-tool-linux-amd64", nil, ""},
		{"cmd", []string{"/c", "C:/bin/agent-tool.exe 2>NUL"}, ""},
		{"cmd", []string{"/c", "C:/bin/agent-tool.exe --profile core+copy 2>NUL"}, "--profile core+copy"},
		{"cmd.exe", []string{"/C", "C:/bin/agent-tool.exe", "--profile", "full"}, "--profile full"},
		{"cmd", []string{"/c", "other.exe --flag"}, ""},
		{"npx", []string{"-y", "other"}, ""},
	} {
		if got := strings.Join(serverFlags(c.command, c.args), " "); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.command, c.args, got, c.want)
		}
	}
}

func TestTOMLKeepsSettings(t *testing.T) {
	const content = `model = "x" # keep

[mcp_servers.agent-tool]
enabled_tools = [
  "read",
  "ssh",
]
env = { AGENT_TOOL_PROFILE = "full" }
command = "cmd"
args = [
  "/c",
  "C:/old/agent-tool.exe --profile core+copy 2>NUL",
]
enabled = false

[mcp_servers.agent-tool.tools.read]
approval_mode = "approve"

[mcp_servers.other]
command = "other"
args = ["--x"]
`
	decode := func(s string) map[string]any {
		t.Helper()
		var v map[string]any
		if _, err := toml.Decode(s, &v); err != nil {
			t.Fatalf("%v\n%s", err, s)
		}
		return v
	}
	for _, input := range []string{content, strings.ReplaceAll(content, "\n", "\r\n")} {
		for goos, server := range map[string]map[string]any{
			"windows": {"command": "cmd", "args": []any{"/c", "C:/new/agent-tool.exe --profile core+copy 2>NUL"}},
			"linux":   {"command": "C:/new/agent-tool.exe", "args": []any{"--profile", "core+copy"}},
		} {
			got, existed, err := setTOMLServer(input, "C:/new/agent-tool.exe", goos)
			if err != nil || !existed {
				t.Fatalf("%s: %v %v", goos, existed, err)
			}
			want := decode(input)
			entry := want["mcp_servers"].(map[string]any)["agent-tool"].(map[string]any)
			entry["command"], entry["args"] = server["command"], server["args"]
			if !reflect.DeepEqual(decode(got), want) || !strings.Contains(got, "# keep") {
				t.Errorf("%s: settings changed:\n%s", goos, got)
			}
			if strings.Contains(input, "\r\n") != strings.Contains(got, "\r\n") || strings.Count(got, "\n") != strings.Count(got, "\r\n") && strings.Contains(got, "\r\n") {
				t.Errorf("%s: line endings changed", goos)
			}
			again, _, err := setTOMLServer(got, "C:/new/agent-tool.exe", goos)
			if err != nil || again != got {
				t.Errorf("%s: second install changed the config: %v\n%s", goos, err, again)
			}
		}
	}

	removed, ok := removeTOMLServer(content)
	servers := decode(removed)["mcp_servers"].(map[string]any)
	if _, left := servers["agent-tool"]; !ok || left || servers["other"] == nil {
		t.Errorf("uninstall:\n%s", removed)
	}
}

func TestTOMLRegistersNew(t *testing.T) {
	for _, content := range []string{"", "model = \"x\"\n", "[mcp_servers.agent-tool.tools.read]\napproval_mode = \"approve\"\n"} {
		got, existed, err := setTOMLServer(content, "/bin/agent-tool", "linux")
		var config tomlConfig
		if err != nil || existed {
			t.Fatalf("%q: %v %v", content, existed, err)
		}
		if _, err := toml.Decode(got, &config); err != nil || config.Servers["agent-tool"].Command != "/bin/agent-tool" {
			t.Errorf("%q: %v\n%s", content, err, got)
		}
	}
	for _, content := range []string{"broken = ", "[mcp_servers]\nagent-tool = { command = \"x\" }\n"} {
		if _, _, err := setTOMLServer(content, "/bin/agent-tool", "linux"); err == nil {
			t.Errorf("accepted %q", content)
		}
	}
}

func TestClaudeKeepsSettings(t *testing.T) {
	const old, updated = "C:/old/agent-tool.exe", "C:/new/agent-tool.exe"
	const content = `{"mcpServers":{"agent-tool":{"type":"stdio","command":"C:/old/agent-tool.exe","args":["--profile","core+copy"],"env":{"A":"b"},"timeout":5},
		"other":{"command":"other","args":["x"]}},
		"projects":{"p":{"mcpServers":{"agent-tool":{"command":"C:/old/agent-tool.exe","args":["--profile","full"]}}},"q":{}}}`
	got, registered, err := updateClaudeServers([]byte(content), updated)
	if err != nil || !registered {
		t.Fatalf("%v %v", registered, err)
	}
	var a, b any
	_ = json.Unmarshal([]byte(strings.ReplaceAll(content, old, updated)), &a)
	if err := json.Unmarshal(got, &b); err != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("settings changed: %v\n%s", err, got)
	}
	if again, registered, err := updateClaudeServers(got, updated); err != nil || !registered || again != nil {
		t.Fatalf("an up-to-date config was rewritten: %v %v\n%s", registered, err, again)
	}
	if _, registered, err = updateClaudeServers([]byte(`{"projects":{}}`), updated); err != nil || registered {
		t.Fatalf("missing registration reported: %v %v", registered, err)
	}
}

func TestJSONKeepsSettings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mcp.json")
	a := agentConfig{name: "Cursor", configPath: file, format: "json", jsonKey: "mcpServers"}
	if err := installJSON(a, "/old/agent-tool"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	custom := strings.Replace(string(data), `"args": []`, `"args": ["--profile","full"],"disabled":true`, 1)
	if err := os.WriteFile(file, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installJSON(a, "/new/agent-tool"); err != nil {
		t.Fatal(err)
	}
	var want, got any
	_ = json.Unmarshal([]byte(strings.Replace(custom, "/old/", "/new/", 1)), &want)
	data, _ = os.ReadFile(file)
	if err := json.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("settings changed: %v\n%s", err, data)
	}
}
