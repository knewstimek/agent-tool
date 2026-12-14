package analyze

import (
	"agent-tool/common"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scopedCall(t *testing.T, root string, in AnalyzeInput, fail bool) string {
	t.Helper()
	in.Project = &ProjectOptions{Storage: "local", Root: root}
	res, out, err := Handle(t.Context(), nil, in)
	if err != nil || res.IsError != fail {
		t.Fatalf("%s: %v %.300s", in.Operation, err, out.Result)
	}
	return out.Result
}

func TestLocalStorageMove(t *testing.T) {
	config := storeTemp(t)
	parent := t.TempDir()
	root := filepath.Join(parent, "local #1")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "sample.exe")
	b, err := os.ReadFile(projectFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	symbolPath := strings.TrimSuffix(projectFixture(t), ".exe") + ".pdb"
	symbols, err := os.ReadFile(symbolPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "symbols.pdb"), symbols, 0600); err != nil {
		t.Fatal(err)
	}
	q := ProjectOptions{Name: "demo", Action: "list", Storage: "local", Root: root}
	if len(projectRows(projectCall(t, q))) != 0 {
		t.Fatal("unexpected project")
	}
	if _, err = os.Stat(filepath.Join(root, ".agent-tool")); !os.IsNotExist(err) {
		t.Fatal("list created a folder")
	}
	q.Action = "create"
	projectCall(t, q)
	annotation := AnalyzeInput{Operation: "annotation_set", FilePath: "sample.exe", VA: "0x140001000", Comment: "local only"}
	scopedCall(t, root, annotation, false)
	read := AnalyzeInput{Operation: "pe_read", FilePath: "sample.exe", OutputFormat: "json", Reads: []PERead{{RVA: "0", Types: "u16"}}}
	var page analysisPage
	if err = json.Unmarshal([]byte(scopedCall(t, root, read, false)), &page); err != nil {
		t.Fatal(err)
	}
	save := AnalyzeInput{Operation: "result_store", FilePath: "sample.exe", ResultID: page.ID, Store: &StoreOptions{Action: "save", Name: "header"}}
	scopedCall(t, root, save, false)
	scopedCall(t, root, AnalyzeInput{Operation: "result_store", FilePath: "sample.exe", Reads: []PERead{{Types: "u16"}}, Store: &StoreOptions{Action: "save", Kind: "layout", Name: "layout"}}, false)
	q.Action = "register"
	q.Member = int64(projectCall(t, q, AnalyzeInput{FilePath: path})["member"].(float64))
	q.Action = "index"
	q.Symbols = "symbols.pdb"
	if info := projectCall(t, q); info["symbol_source"] != "symbols.pdb" {
		t.Fatal(info)
	}
	q.Action = "put"
	q.Kind = "finding"
	q.Key = "source"
	q.Record = &ProjectRecord{Text: "header", State: "fact", Source: "read", Evidence: []string{"MZ"}, Result: "header"}
	projectCall(t, q)
	q.Action = "files"
	files := projectRows(projectCall(t, q))[0].(map[string]any)
	if files["path"] != "sample.exe" || files["annotations_path"] != ".agent-tool/annotations.sqlite" {
		t.Fatal(files)
	}
	for _, name := range []string{"project.sqlite", "annotations.sqlite", ".gitignore", "layouts", "results"} {
		if _, err = os.Stat(filepath.Join(root, ".agent-tool", name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = os.Stat(filepath.Join(config, "agent-tool", "analysis-projects.sqlite")); !os.IsNotExist(err) {
		t.Fatal("global project created")
	}
	global := projectSetup(t, path)
	if global.Member != 1 {
		t.Fatal(global)
	}
	if x := annotationCall(t, AnalyzeInput{Operation: "annotation_list", FilePath: path}); len(x.Items) != 0 {
		t.Fatal("local annotation visible globally")
	}
	storeCall(t, path, page.ID, StoreOptions{Action: "save", Name: "bad"}, true)
	storeCall(t, path, "", StoreOptions{Action: "load", Name: "header"}, true)
	storeCall(t, path, "", StoreOptions{Action: "load", Kind: "layout", Name: "layout"}, true)
	globalNote := annotation
	globalNote.FilePath = path
	globalNote.Comment = "global only"
	annotationCall(t, globalNote)
	globalRead := read
	globalRead.FilePath = path
	pg := jsonAnalysis(t, globalRead)
	save.ResultID = pg.ID
	scopedCall(t, root, save, true)
	storeCall(t, path, pg.ID, *save.Store, false)
	moved := filepath.Join(parent, "moved")
	if err = os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	q.Root = moved
	q.Action = "register"
	q.Kind = ""
	q.Record = nil
	q.Key = ""
	if projectCall(t, q, AnalyzeInput{FilePath: "sample.exe"})["duplicate"] != true {
		t.Fatal("move created new version")
	}
	q.Action = "open"
	summary := projectCall(t, q)
	if summary["annotations"] != float64(1) || summary["results"] != float64(1) || summary["facts"] != float64(1) {
		t.Fatal(summary)
	}
	q.Action = "records"
	if projectRows(projectCall(t, q))[0].(map[string]any)["result_status"] != "linked" {
		t.Fatal("broken archive link")
	}
	q.Action = "index"
	q.Profile = true
	if projectCall(t, q)["profile"].(map[string]any)["cache_hit"] != true {
		t.Fatal("lost index")
	}
	annotation.Operation = "annotation_list"
	s := scopedCall(t, moved, annotation, false)
	if !strings.Contains(s, "local only") || strings.Contains(s, "global only") {
		t.Fatal(s)
	}
	save.Store.Action = "load"
	save.ResultID = ""
	if !strings.Contains(scopedCall(t, moved, save, false), "23117") {
		t.Fatal("lost result")
	}
	read.Reads = []PERead{{RVA: "0", SavedLayout: "layout"}}
	scopedCall(t, moved, AnalyzeInput{Operation: "type_info", FilePath: "sample.exe", TypeName: "Point", PDBPath: symbolPath}, true)
	if !strings.Contains(scopedCall(t, moved, read, false), "23117") {
		t.Fatal("lost layout")
	}
}

func TestLocalStorageWorkspaceDefault(t *testing.T) {
	storeTemp(t)
	root := t.TempDir()
	defer common.SetWorkspace(common.GetWorkspace())
	common.SetWorkspace(root)
	q := ProjectOptions{Action: "create", Storage: "local", Name: "demo"}
	projectCall(t, q)
	if _, err := os.Stat(filepath.Join(root, ".agent-tool", "project.sqlite")); err != nil {
		t.Fatal(err)
	}
	q.Action = "list"
	q.Root = root
	if len(projectRows(projectCall(t, q))) != 1 {
		t.Fatal("default root mismatch")
	}
}
func TestLocalStorageIsolation(t *testing.T) {
	storeTemp(t)
	root, other := t.TempDir(), t.TempDir()
	q := ProjectOptions{Name: "same", Action: "create", Storage: "local", Root: root}
	projectCall(t, q)
	q.Action = "open"
	q.Root = other
	projectFails(t, q, "no local project")
	q.Action = "create"
	projectCall(t, q)
	q.Storage = "global"
	projectFails(t, q, "requires storage=local")
	q.Storage = "wrong"
	projectFails(t, q, "storage must")
	scopedCall(t, root, AnalyzeInput{Operation: "annotation_set", FilePath: projectFixture(t), VA: "1000", Comment: "test"}, true)
	if err := os.WriteFile(filepath.Join(other, "file.bin"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	q.Storage = "local"
	q.Action = "register"
	projectCall(t, q, AnalyzeInput{FilePath: "file.bin"})
	q.Root = root
	q.Action = "files"
	if len(projectRows(projectCall(t, q))) != 0 {
		t.Fatal("cross-root member")
	}
}
