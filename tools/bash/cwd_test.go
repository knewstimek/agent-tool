package bash

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-tool/common"
)

func TestNewSessionStartsInWorkspace(t *testing.T) {
	old := common.GetWorkspace()
	t.Cleanup(func() { common.SetWorkspace(old) })
	workspace, other := t.TempDir(), t.TempDir()
	for dir, text := range map[string]string{workspace: "workspace-dir", other: "explicit-dir"} {
		if err := os.WriteFile(filepath.Join(dir, "where.txt"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	common.SetWorkspace(workspace)
	for _, tc := range []struct{ id, cwd, want string }{
		{"cwd-default", "", "workspace-dir"},
		{"cwd-explicit", other, "explicit-dir"},
	} {
		// The shell holds its directory open, which blocks TempDir cleanup.
		t.Cleanup(func() { Handle(t.Context(), nil, BashInput{SessionID: tc.id, Disconnect: true}) })
		res, out, err := Handle(t.Context(), nil, BashInput{SessionID: tc.id, Cwd: tc.cwd, Command: "cat where.txt"})
		if err != nil || res.IsError || !strings.Contains(out.Output, tc.want) {
			t.Errorf("%s: output %q, want %q (%v %+v)", tc.id, out.Output, tc.want, err, res.Content)
		}
	}

	common.SetWorkspace(filepath.Join(workspace, "missing"))
	res, _, err := Handle(t.Context(), nil, BashInput{SessionID: "cwd-missing", Command: "echo x"})
	if err != nil || !res.IsError {
		t.Fatalf("a missing workspace must not run the command elsewhere: %v %+v", err, res)
	}
}
