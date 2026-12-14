package analyze

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestResumeChild(t *testing.T) {
	if os.Getenv("AGENT_TEST_RESUME") == "" {
		t.Skip("child only")
	}
	q := ProjectOptions{Name: "demo", Action: "open"}
	s := projectCall(t, q)
	if s["facts"] != float64(1) || s["open_tasks"] != float64(2) || s["indexed_versions"] != float64(1) || len(s["resume"].([]any)) != 1 {
		t.Fatal(s)
	}
	q.Action = "search"
	q.Query = "supporting file"
	found := projectRows(projectCall(t, q))
	if len(found) != 1 {
		t.Fatal(found)
	}
	q.Action = "history"
	q.Key = found[0].(map[string]any)["key"].(string)
	q.Query = ""
	raw, _ := json.Marshal(projectCall(t, q))
	if !strings.Contains(string(raw), "supporting file") {
		t.Fatal(string(raw))
	}
	q.Action = "timeline"
	q.Query = "run1"
	q.Key = ""
	if len(projectRows(projectCall(t, q))) != 3 {
		t.Fatal("missing session history")
	}
	q.Action = "tasks"
	q.Query = ""
	first := projectCall(t, q, AnalyzeInput{MaxResults: 1})
	next := projectCall(t, q, AnalyzeInput{MaxResults: 1, ResultOffset: 1})
	if first["next_offset"] != float64(1) || projectRows(first)[0].(map[string]any)["key"] == projectRows(next)[0].(map[string]any)["key"] {
		t.Fatal(first, next)
	}
}
func TestResumeProject(t *testing.T) {
	storeTemp(t)
	path := projectFixture(t)
	q := projectSetup(t, path)
	q.Action = "index"
	projectCall(t, q)
	for _, k := range []string{"a", "b", "activity"} {
		q.Action = "put"
		q.Kind = "task"
		q.Key = k
		if k == "activity" {
			q.Kind = "progress"
		}
		q.Record = &ProjectRecord{Text: "review", Session: "run1", State: "open", Target: "header", Next: "check evidence"}
		projectCall(t, q)
	}
	q.Kind = "finding"
	q.Record = &ProjectRecord{State: "fact", Source: "sample", Evidence: []string{"supporting file"}, Text: "reviewed"}
	q.Key = "evidence"
	projectCall(t, q)
	other := ProjectOptions{Name: "other", Action: "create"}
	projectCall(t, other)
	other.Action = "register"
	projectCall(t, other, AnalyzeInput{FilePath: path})
	other.Action = "search"
	other.Query = "supporting file"
	if len(projectRows(projectCall(t, other))) != 0 {
		t.Fatal("cross-project search")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestResumeChild$")
	cmd.Env = append(os.Environ(), "AGENT_TEST_RESUME=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %.540s", err, out)
	}
}
