package procexec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-tool/common"
)

func TestCwdHelper(t *testing.T) {
	if os.Getenv("AGENT_TOOL_CWD_HELPER") != "1" {
		return
	}
	text, _ := os.ReadFile("where.txt")
	fmt.Printf("ran in %s\n", text)
	os.Exit(0)
}

func TestRunsInWorkspaceByDefault(t *testing.T) {
	old := common.GetWorkspace()
	t.Cleanup(func() { common.SetWorkspace(old) })
	workspace, other := t.TempDir(), t.TempDir()
	for dir, text := range map[string]string{workspace: "workspace-dir", other: "explicit-dir"} {
		if err := os.WriteFile(filepath.Join(dir, "where.txt"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	common.SetWorkspace(workspace)
	run := func(cwd string) (string, bool) {
		res, out, err := Handle(t.Context(), nil, ProcExecInput{
			Command: os.Args[0], Args: []string{"-test.run=^TestCwdHelper$"},
			Env: []string{"AGENT_TOOL_CWD_HELPER=1"}, Cwd: cwd,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out.Stdout, !res.IsError
	}
	if got, ok := run(""); !ok || !strings.Contains(got, "workspace-dir") {
		t.Errorf("default cwd: %q", got)
	}
	if got, ok := run(other); !ok || !strings.Contains(got, "explicit-dir") {
		t.Errorf("explicit cwd: %q", got)
	}
	common.SetWorkspace(filepath.Join(workspace, "missing"))
	if _, ok := run(""); ok {
		t.Error("a missing workspace must not run the command elsewhere")
	}
}
