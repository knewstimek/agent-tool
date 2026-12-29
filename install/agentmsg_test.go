package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMessageHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	const initial = `{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"a"}]}],"Stop":[{"hooks":[{"type":"command","command":"mine"}]}]}}`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	var before map[string]any
	_ = json.Unmarshal([]byte(initial), &before)

	// A plain install must not opt anyone in.
	if installed, err := updateMessageHooks(path, "/bin/one", false); err != nil || installed || !reflect.DeepEqual(read(), before) {
		t.Fatalf("plain install changed the settings: %v %v", installed, err)
	}
	for _, step := range []struct {
		exe string
		add bool
	}{{"/bin/one", true}, {"/bin/two", false}, {"/bin/two", true}} {
		if installed, err := updateMessageHooks(path, step.exe, step.add); err != nil || !installed {
			t.Fatalf("%+v: %v %v", step, installed, err)
		}
		data, _ := os.ReadFile(path)
		if n := strings.Count(string(data), `"command": "`+step.exe+`"`); n != 2 || strings.Count(string(data), "asyncRewake") != 2 {
			t.Fatalf("%+v: want one hook per event:\n%s", step, data)
		}
	}
	if installed, err := updateMessageHooks(path, "", false); err != nil || installed || !reflect.DeepEqual(read(), before) {
		t.Fatalf("uninstall did not restore the settings: %v %v %v", installed, err, read())
	}

	// Settings that cannot be understood are left alone.
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := updateMessageHooks(path, "/bin/one", true); err == nil {
		t.Fatal("broken settings accepted")
	}
	if data, _ := os.ReadFile(path); string(data) != "{broken" {
		t.Fatalf("broken settings overwritten: %s", data)
	}
}

func TestCheckClaudeVersion(t *testing.T) {
	for output, ok := range map[string]bool{
		"2.1.333 (Claude Code)": true, "2.2.0": true, "2.1.332 (Claude Code)": false, "1.9.999": false, "": false,
	} {
		if err := checkClaudeVersion(output); (err == nil) != ok {
			t.Errorf("%q: %v", output, err)
		}
	}
}
