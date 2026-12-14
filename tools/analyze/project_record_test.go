package analyze

import (
	"encoding/json"
	"strings"
	"testing"
)

func projectFails(t *testing.T, q ProjectOptions, want string) {
	t.Helper()
	res, out, err := Handle(t.Context(), nil, AnalyzeInput{Operation: "project", Project: &q})
	if err != nil || !res.IsError || !strings.Contains(out.Result, want) {
		t.Fatalf("expected %s, got %v %s", want, err, out.Result)
	}
}
func TestProjectKnowledge(t *testing.T) {
	storeTemp(t)
	in := annotationTestInput(t)
	in.Operation = "annotation_set"
	note := annotationCall(t, in).Items[0]
	saved := jsonAnalysis(t, AnalyzeInput{Operation: "hexdump", FilePath: in.FilePath, Length: 3})
	storeCall(t, in.FilePath, saved.ID, StoreOptions{Action: "save", Name: "initial"}, false)
	q := ProjectOptions{Name: "notes", Action: "create"}
	projectCall(t, q)
	q.Action = "register"
	q.Member = int64(projectCall(t, q, in)["member"].(float64))
	q.Action = "put"
	q.Key = "finding"
	q.Kind = "finding"
	confidence := 0.5
	q.Record = &ProjectRecord{Annotation: note.ID, Source: "review", Evidence: []string{"original evidence"}, Text: "observed value", Confidence: &confidence, State: "hypothesis"}
	projectCall(t, q)
	projectFails(t, q, "revision conflict")
	q.Revision = 1
	q.Record.State = "fact"
	q.Record.Evidence = []string{"new evidence"}
	projectCall(t, q)
	q.Action = "history"
	history := projectRows(projectCall(t, q))
	data, _ := json.Marshal(history)
	if len(history) != 2 || !strings.Contains(string(data), "original evidence") || !strings.Contains(string(data), note.ID) {
		t.Fatal(history)
	}
	q.Action = "put"
	q.Revision = 0
	q.Key = "codes"
	q.Kind = "enum"
	q.Record = &ProjectRecord{Target: "header", Enum: map[string]string{"1": "first"}, Related: []string{"finding"}}
	projectCall(t, q)
	q.Action = "clear_index"
	projectCall(t, q)
	q.Action = "records"
	q.Key = ""
	q.Kind = ""
	if len(projectRows(projectCall(t, q))) != 2 {
		t.Fatal("records lost")
	}
}
func TestPinnedProjectType(t *testing.T) {
	storeTemp(t)
	path := projectFixture(t)
	q := projectSetup(t, path)
	storeCall(t, path, "", StoreOptions{Action: "save", Kind: "layout", Name: "word"}, false, PERead{Types: "u16"})
	q.Action = "put"
	q.Key = "header"
	q.Kind = "struct"
	q.Record = &ProjectRecord{Target: "0", Layout: &PERead{SavedLayout: "word"}}
	projectCall(t, q)
	storeCall(t, path, "", StoreOptions{Action: "delete", Kind: "layout", Name: "word"}, false)
	query := q
	query.Kind = "query"
	query.Key = "read"
	query.Record = &ProjectRecord{TypeKey: "header", Request: map[string]any{"operation": "pe_read", "reads": []any{map[string]any{"rva": "0"}}}}
	if projectCall(t, query)["type_revision"] != float64(1) {
		t.Fatal("not pinned")
	}
	q.Revision = 1
	q.Record.Layout = &PERead{Types: "u8"}
	projectCall(t, q)
	query.Action = "replay"
	v := projectCall(t, query)
	raw, _ := json.Marshal(v)
	if !strings.Contains(string(raw), "[23117]") {
		t.Fatal(v)
	}
}
