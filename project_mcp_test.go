package main

import (
	"encoding/json"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestProjectWorkflowMCP(t *testing.T) {
	root := os.Getenv("AGENT_MCP_PROJECT_RESTART")
	child := root != ""
	if !child {
		root = t.TempDir()
		for _, k := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME"} {
			t.Setenv(k, root)
		}
	}
	sample := filepath.Join(root, "fixture.exe")
	notes := filepath.Join(root, "custom.sqlite")
	peer := fullSession(t)
	call := func(args map[string]any) map[string]any {
		t.Helper()
		res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("call %v: %v %.400v", args["operation"], err, res)
		}
		var page map[string]any
		if err = json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	project := func(action string, member int, opts map[string]any) map[string]any {
		t.Helper()
		q := map[string]any{"name": "demo", "action": action}
		if member > 0 {
			q["member"] = member
		}
		for k, v := range opts {
			q[k] = v
		}
		args := map[string]any{"operation": "project", "project": q}
		if action == "register" {
			args["file_path"] = sample
			args["annotations_path"] = notes
		}
		return call(args)
	}
	if child {
		summary := project("open", 0, nil)
		if summary["facts"] != float64(1) || summary["indexed_versions"] != float64(1) {
			t.Fatal(summary)
		}
		profile := project("index", 1, map[string]any{"profile": true})
		if profile["profile"].(map[string]any)["cache_hit"] != true {
			t.Fatal(profile)
		}
		data, err := os.ReadFile(sample)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, []byte("\x00second release\x00")...)
		if err = os.WriteFile(sample, data, 0600); err != nil {
			t.Fatal(err)
		}
		second := project("register", 0, nil)
		if second["parent"] != float64(1) || second["member"] != float64(2) {
			t.Fatal(second)
		}
		project("index", 2, nil)
		changes := project("compare", 2, map[string]any{"kind": "string", "query": "added"})
		if changes["total"].(float64) < 1 {
			t.Fatal(changes)
		}
		hits := project("search", 1, map[string]any{"query": "original source", "kind": "finding"})
		r := hits["rows"].([]any)[0].(map[string]any)["data"].(map[string]any)
		if r["note"].(map[string]any)["comment"] != "original source" {
			t.Fatal(r)
		}
		jobs := project("batch", 2, map[string]any{"jobs": []any{map[string]any{"id": "text", "kind": "string", "query": "second release"}}})
		if jobs["jobs"].([]any)[0].(map[string]any)["total"] != float64(1) {
			t.Fatal(jobs)
		}
		return
	}
	data, err := os.ReadFile("tools/analyze/testdata/pdb/fixture_x64.exe")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(sample, data, 0600); err != nil {
		t.Fatal(err)
	}
	note := call(map[string]any{"operation": "annotation_set", "file_path": sample, "annotations_path": notes, "va": "0x140001000", "comment": "original source"})
	id := note["annotations"].([]any)[0].(map[string]any)["id"]
	project("create", 0, nil)
	project("register", 0, nil)
	project("index", 1, nil)
	project("put", 1, map[string]any{"key": "evidence", "kind": "finding", "record": map[string]any{"text": "review complete", "annotation": id, "source": "manual review", "state": "fact"}})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestProjectWorkflowMCP$")
	cmd.Env = append(os.Environ(), "AGENT_MCP_PROJECT_RESTART="+root)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restart %v %.600s", err, output)
	}
}
