package install

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/tailscale/hujson"
)

func TestOpenCode(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, "opencode", "opencode.jsonc")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	initial := []byte(`{
 // keep this comment
 "mcp":{"servers":{"other":{"type":"local","command":["other"]},}},
 "permission":{"bash":"ask"},
}`)
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	agents, err := getAgents()
	if err != nil {
		t.Fatal(err)
	}
	a := agents["opencode"]
	if a.configPath != path {
		t.Fatal(a.configPath)
	}
	read := func() []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte("// keep this comment")) || !bytes.Contains(b, []byte(`"other":{"type":"local","command":["other"]}`)) || !bytes.Contains(b, []byte(`"permission":{"bash":"ask"}`)) {
			t.Fatalf("lost config: %s", b)
		}
		return b
	}
	exe := filepath.Join(dir, "한글 path", "agent-tool.exe")
	if err := registerAgent(a, exe); err != nil {
		t.Fatal(err)
	}
	first := read()
	if err := registerAgent(a, exe); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, read()) {
		t.Fatal("repeated install changed configuration")
	}
	doc, err := hujson.Parse(first)
	if err != nil {
		t.Fatal(err)
	}
	cmd := doc.Find("/mcp/servers/agent-tool/command/0")
	if cmd == nil || cmd.Value.(hujson.Literal).String() != exe {
		t.Fatalf("wrong command: %s", first)
	}
	if err := uninstallFromAgent(a); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(read(), []byte("agent-tool")) {
		t.Fatal("registration remains")
	}
}

func TestOpenCodeSkills(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	agents, err := getAgents()
	if err != nil {
		t.Fatal(err)
	}
	a := agents["opencode"]
	path := filepath.Join(dir, "opencode", "skills", "agent-tool-reversing", "SKILL.md")
	if a.skillsDir != filepath.Dir(filepath.Dir(path)) {
		t.Fatal(a.skillsDir)
	}
	old := installSkills
	defer func() { installSkills = old }()
	run := func(optIn bool) {
		t.Helper()
		installSkills = optIn
		if err := installForAgent(a, filepath.Join(dir, "agent-tool")); err != nil {
			t.Fatal(err)
		}
	}
	run(false)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unexpected skill install")
	}
	run(true)
	want, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(want, []byte("decompile_mode")) {
		t.Fatal("missing skill", err)
	}
	if err := os.WriteFile(path, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	run(false)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatal("refresh failed", err)
	}
	if err := uninstallFromAgent(a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("skill remains")
	}
}

func TestOpenCodePreservesSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "opencode.json")
	for _, data := range []string{`{"mcp":`, `{"mcp":{"servers":[]}}`, `{"mcp":{"servers":{"agent-tool":{"type":"remote"}}}}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := updateOpenCode(path, "new"); err == nil {
			t.Fatalf("accepted %s", data)
		}
		if err := updateOpenCode(path, ""); err == nil {
			t.Fatalf("uninstall accepted %s", data)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != data {
			t.Fatalf("changed %s", data)
		}
	}
	data := `{"mcp":{"servers":{"agent-tool":{"type":"local","command":["old","arg"],"enabled":false}}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updateOpenCode(path, "new"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, bytes.Replace([]byte(data), []byte("old"), []byte("new"), 1)) {
		t.Fatalf("changed options: %s", got)
	}
}
