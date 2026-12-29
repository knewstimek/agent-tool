package agentmsg

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("AGENTMSG_TEST_CHILD") != "" {
		os.Stdout.WriteString("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	os.Exit(m.Run())
}

// startNamed runs this test binary under another name until the test ends.
func startNamed(t *testing.T, name, dir string, args ...string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "AGENTMSG_TEST_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = cmd.Wait()
	})
	if _, err := io.ReadFull(stdout, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
}

func TestRunningProcesses(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "two words \uac00")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	startNamed(t, "agentmsg-probe", dir, "--prompt", "a b", "")
	found, err := runningProcesses("agentmsg-probe")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || !sameDir(found[0].dir, dir) || !slices.Equal(found[0].args[1:], []string{"--prompt", "a b", ""}) {
		t.Errorf("processes = %q, want one in %q", found, dir)
	}
}

func TestShowsOpenCodeTabs(t *testing.T) {
	for line, want := range map[string]bool{
		"opencode": true, "opencode some/dir": true, "opencode -c": true, "opencode --session run": true,
		"opencode --prompt=x dir": true, "opencode serve --service": false, "opencode --print-logs run hi": false,
		"opencode --standalone": false, "opencode --server=http://x": false, "opencode api session.list": false,
	} {
		if got := showsOpenCodeTabs(strings.Fields(line)); got != want {
			t.Errorf("%q = %v, want %v", line, got, want)
		}
	}
}

func TestTabsOfWindows(t *testing.T) {
	scope := func(ids ...string) (s openCodeScope) {
		for _, id := range ids {
			s.Tabs = append(s.Tabs, openCodeTab{ID: id})
		}
		return s
	}
	here, gone := filepath.FromSlash("/work/here"), filepath.FromSlash("/work/gone")
	cwd := map[string]openCodeScope{here: scope("a", "b"), gone: scope("c")}
	ids := func(processes ...process) string {
		var out []string
		for _, tab := range tabsOfWindows(processes, scope("g", "a"), cwd) {
			out = append(out, tab.ID)
		}
		return strings.Join(out, ",")
	}
	window := process{args: []string{"opencode"}, dir: here + string(filepath.Separator)}
	if got := ids(window, window); got != "a,b,g" {
		t.Errorf("one directory open: %q", got)
	}
	if got := ids(process{args: []string{"opencode", "serve"}, dir: gone}); got != "" {
		t.Errorf("only the server runs: %q", got)
	}
}
