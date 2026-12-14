package analyze

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func projectCall(t *testing.T, q ProjectOptions, in ...AnalyzeInput) resultRow {
	t.Helper()
	var input AnalyzeInput
	if len(in) > 0 {
		input = in[0]
	}
	input.Operation = "project"
	input.Project = &q
	res, out, err := Handle(t.Context(), nil, input)
	if err != nil || res.IsError {
		t.Fatalf("%s %v %.320s", q.Action, err, out.Result)
	}
	var r resultRow
	if err = json.Unmarshal([]byte(out.Result), &r); err != nil {
		t.Fatal(err)
	}
	return r
}
func projectRows(r resultRow) []any { return r["rows"].([]any) }
func projectSetup(t *testing.T, path string) ProjectOptions {
	t.Helper()
	q := ProjectOptions{Name: "demo", Action: "create"}
	projectCall(t, q)
	q.Action = "register"
	r := projectCall(t, q, AnalyzeInput{FilePath: path})
	q.Member = int64(r["member"].(float64))
	return q
}
func TestProjectReadChild(t *testing.T) {
	id := os.Getenv("AGENT_TEST_PROJECT_NOTE")
	if id == "" {
		t.Skip("restart only")
	}
	q := ProjectOptions{Name: "demo", Action: "open"}
	r := projectCall(t, q)
	if r["results"] != float64(1) || r["annotations"] != float64(1) {
		t.Fatal(r)
	}
	q.Action = "links"
	data, _ := json.Marshal(projectCall(t, q))
	for _, s := range []string{id, "사례", "saved", `"revision":"1"`} {
		if !strings.Contains(string(data), s) {
			t.Fatal(string(data))
		}
	}
}
func TestProjectRegistration(t *testing.T) {
	storeTemp(t)
	in := annotationTestInput(t)
	in.Operation = "annotation_set"
	in.Evidence = []AnnotationEvidence{{Kind: "user", Detail: "사례"}}
	note := annotationCall(t, in).Items[0]
	p := jsonAnalysis(t, AnalyzeInput{FilePath: in.FilePath, Operation: "hexdump", Length: 4})
	storeCall(t, in.FilePath, p.ID, StoreOptions{Action: "save", Name: "saved"}, false)
	q := ProjectOptions{Name: "demo", Action: "create"}
	projectCall(t, q)
	if len(projectRows(projectCall(t, ProjectOptions{Action: "list"}))) != 1 {
		t.Fatal("list")
	}
	q.Action = "register"
	a := projectCall(t, q, in)
	b := projectCall(t, q, in)
	if b["duplicate"] != true || a["member"] != b["member"] {
		t.Fatal(a, b)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestProjectReadChild$")
	cmd.Env = append(os.Environ(), "AGENT_TEST_PROJECT_NOTE="+note.ID)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restart: %v %.500s", err, output)
	}
	in.Operation = "annotation_list"
	original := annotationCall(t, in).Items[0]
	if original.ID != note.ID || original.Revision != note.Revision || original.Evidence[0].Detail != "사례" {
		t.Fatal(original)
	}
	data, _ := os.ReadFile(in.FilePath)
	copyInput := in
	copyInput.FilePath = rangeFixture(t, data)
	copyMember := projectCall(t, q, copyInput)
	if copyMember["member"] == a["member"] || copyMember["sha256"] != a["sha256"] {
		t.Fatal(copyMember)
	}
	if err := os.WriteFile(in.FilePath, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := projectCall(t, q, in)
	if changed["parent"] != a["member"] || changed["sha256"] == a["sha256"] {
		t.Fatal(changed)
	}
	q.Action = "files"
	if len(projectRows(projectCall(t, q))) != 3 {
		t.Fatal("versions")
	}
}
