package analyze

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func storeCall(t *testing.T, path, id string, o StoreOptions, fail bool, reads ...PERead) string {
	t.Helper()
	res, out, err := Handle(t.Context(), nil, AnalyzeInput{Operation: "result_store", FilePath: path, Store: &o, ResultID: id, Reads: reads})
	if err != nil || res.IsError != fail {
		t.Fatalf("%s %v %s", o.Action, err, out.Result)
	}
	return out.Result
}
func storeTemp(t *testing.T) string {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	root, err := os.UserConfigDir()
	if err != nil || !strings.HasPrefix(root, dir) {
		t.Fatal("test configuration root", err)
	}
	return dir
}
func TestStoreReloadChild(t *testing.T) {
	path := os.Getenv("AGENT_ANALYSIS_RESTART_SAMPLE")
	if path == "" {
		t.Skip("child process only")
	}
	raw := storeCall(t, path, "", StoreOptions{Action: "load", Name: "한글"}, false)
	var page analysisPage
	if err := json.Unmarshal([]byte(raw), &page); err != nil || page.Total != 2 || page.ID == "" || !strings.Contains(raw, "18446744073709551615") {
		t.Fatal(raw)
	}
	linked := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, FromResult: page.ID, Reads: []PERead{{SavedLayout: "record"}}})
	if !strings.Contains(string(linked.Rows[0]), "제목") {
		t.Fatal(linked)
	}
}
func TestStoreRestart(t *testing.T) {
	root := storeTemp(t)
	img := syntheticPE(0x8664, 0, 0, func(b []byte) {
		for _, off := range []int{0, 12} {
			copy(b[off:], bytes.Repeat([]byte{255}, 8))
			copy(b[off+8:], encodeUTF16LE("제목"))
		}
	})
	path := rangeFixture(t, img)
	shape := PERead{Fields: []PEReadField{{Name: "info.n", Type: "u64"}, {Name: "info.title", Type: "utf16le", Length: 4}}}
	src := shape
	src.RVA = "1000"
	src.Count = 2
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, Reads: []PERead{src}, MaxResults: 1})
	storeCall(t, path, p.ID, StoreOptions{Action: "name", Name: "temporary"}, false)
	storeCall(t, path, p.ID, StoreOptions{Action: "save", Name: "한글"}, false)
	storeCall(t, path, p.ID, StoreOptions{Action: "save", Name: "한글"}, true)
	storeCall(t, path, "", StoreOptions{Action: "save", Kind: "layout", Name: "record"}, false, shape)
	list := storeCall(t, path, "", StoreOptions{Action: "list"}, false)
	for _, token := range []string{"temporary", "한글", "record", `"rows":2`, `"bytes":`} {
		if !strings.Contains(list, token) {
			t.Fatal(list)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStoreReloadChild$")
	cmd.Env = append(os.Environ(), "AGENT_ANALYSIS_RESTART_SAMPLE="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %.350s", err, output)
	}
	for _, ext := range []string{"csv", "jsonl"} {
		dest := filepath.Join(root, "result."+ext)
		opts := StoreOptions{Action: "export", Output: dest}
		storeCall(t, path, p.ID, opts, false)
		storeCall(t, path, p.ID, opts, true)
		data, err := os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("18446744073709551615")) || !bytes.Contains(data, []byte("제목")) {
			t.Fatal("lossy export")
		}
		if ext == "csv" {
			records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
			if err != nil || len(records) != 3 || records[2][1] != "false" || !strings.Contains(strings.Join(records[2], ""), "제목") {
				t.Fatal(records, err)
			}
		} else {
			rows := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
			if len(rows) != 2 || !json.Valid(rows[0]) || !json.Valid(rows[1]) {
				t.Fatal(string(data))
			}
		}
	}
	storeCall(t, path, p.ID, StoreOptions{Action: "delete"}, false)
	if _, err := globalStorage.lookupView(p.ID, nil, path); err == nil {
		t.Fatal("session delete failed")
	}
	img[len(img)-1]++
	if err := os.WriteFile(path, img, 0600); err != nil {
		t.Fatal(err)
	}
	storeCall(t, path, "", StoreOptions{Action: "load", Name: "한글"}, true)
	if list = storeCall(t, path, "", StoreOptions{Action: "list"}, false); !strings.Contains(list, "stale") {
		t.Fatal(list)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if list = storeCall(t, path, "", StoreOptions{Action: "list"}, false); !strings.Contains(list, "missing_source") {
		t.Fatal(list)
	}
	storeCall(t, path, "", StoreOptions{Action: "delete", Name: "한글"}, false)
	if raw := storeCall(t, path, "", StoreOptions{Action: "load", Kind: "layout", Name: "record"}, false); !strings.Contains(raw, "info.title") {
		t.Fatal(raw)
	}
	storeCall(t, path, "", StoreOptions{Action: "delete", Kind: "layout", Name: "record"}, false)
	if _, err := globalStorage.loadLayout("record"); err == nil {
		t.Fatal("layout delete failed")
	}
}
func TestStorePartialAndSchema(t *testing.T) {
	root := storeTemp(t)
	path := rangeFixture(t, []byte("first\x00second\x00"))
	p := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: path, MaxResults: 1})
	if !p.Partial {
		t.Fatal(p)
	}
	dest := filepath.Join(root, "partial.jsonl")
	storeCall(t, path, p.ID, StoreOptions{Action: "export", Output: dest}, false)
	data, err := os.ReadFile(dest)
	if err != nil || !bytes.Contains(data, []byte(`"partial":true`)) {
		t.Fatal(err, string(data))
	}
	dir, err := globalStorage.archiveDir(path, "layout")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bad, _ := globalStorage.archiveFile(path, "layout", "bad")
	for _, s := range []string{fmt.Sprintf("{\"Version\":%d}\n{}\n", archiveVersion+1), "{\"Version\":1,\"Kind\":\"layout\",\"Name\":\"bad\"}\n{\"Layout\":{\"types\":\"bogus\"}}\n"} {
		if err := os.WriteFile(bad, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := globalStorage.loadLayout("bad"); err == nil {
			t.Fatal("accepted invalid layout")
		}
	}
}
