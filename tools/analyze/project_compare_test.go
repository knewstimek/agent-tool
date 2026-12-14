package analyze

import (
	"debug/pe"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestProjectMatches(t *testing.T) {
	makeItems := func(list ...string) []*indexedItem {
		var a []*indexedItem
		for i, d := range list {
			if d != "" {
				a = append(a, &indexedItem{Key: fmt.Sprint(i), Digest: d})
			}
		}
		return a
	}
	a := makeItems("a", "b", "c", "d", "e", "e", "", "", "", "old")
	b := makeItems("a", "z", "", "", "", "", "b", "e", "g", "new")
	counts := map[string]int{}
	for _, c := range matchItems(a, b) {
		counts[c.State]++
	}
	for _, key := range []string{"unchanged", "moved", "changed", "removed", "added", "review"} {
		if counts[key] == 0 {
			t.Fatal(key, counts)
		}
	}
}
func TestIncrementalProject(t *testing.T) {
	storeTemp(t)
	data, err := os.ReadFile(projectFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, make([]byte, 300000)...)
	path := rangeFixture(t, data)
	q := projectSetup(t, path)
	q.Symbols = "none"
	q.Action = "index"
	q.Profile = true
	projectCall(t, q)
	q.Action = "lookup"
	q.Kind = "function"
	rows := projectRows(projectCall(t, q))
	if len(rows) < 2 {
		t.Fatal(rows)
	}
	q.Kind = "reference"
	refs := projectRows(projectCall(t, q))
	var fn map[string]any
	for _, ref := range refs {
		target := ref.(map[string]any)["data"].(map[string]any)["target"]
		for _, record := range rows {
			row := record.(map[string]any)
			if row["key"] == target {
				fn = row["data"].(map[string]any)
				break
			}
		}
		if fn != nil {
			break
		}
	}
	if fn == nil {
		t.Fatal("expected an indexed callee")
	}
	rva, _ := parseHexAddr(fn["rva"].(string))
	f, err := pe.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	off, _, err := rvaToFileOffset(f, uint32(rva))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	q.Kind = "struct"
	q.Key = "oldtype"
	q.Action = "put"
	q.Record = &ProjectRecord{Target: fn["rva"].(string), Layout: &PERead{Types: "u16"}}
	projectCall(t, q)
	q.Record = nil
	q.Action = "register"
	q.Parent = q.Member
	q.Key = ""
	q.Kind = ""
	copyPath := rangeFixture(t, data)
	q.Member = int64(projectCall(t, q, AnalyzeInput{FilePath: copyPath})["member"].(float64))
	q.Action = "index"
	same := projectCall(t, q)
	if same["profile"].(map[string]any)["computed_functions"] != float64(0) {
		t.Fatal(same)
	}
	q.Action = "compare"
	d := projectCall(t, q)
	if d["counts"].(map[string]any)["unchanged"] != float64(len(rows)) {
		t.Fatal(d["counts"])
	}
	if body, _ := json.Marshal(d); !strings.Contains(string(body), "struct:oldtype@1") {
		t.Fatal("missing type proposal")
	}
	data[off] ^= 1
	if err := os.WriteFile(copyPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	q.Action = "register"
	q.Member = int64(projectCall(t, q, AnalyzeInput{FilePath: copyPath})["member"].(float64))
	q.Action = "index"
	incremental := projectCall(t, q)
	metrics := incremental["profile"].(map[string]any)
	t.Logf("incremental %v", metrics)
	if metrics["reused_functions"].(float64) < 1 || metrics["computed_functions"].(float64) < 1 || metrics["reused_string_bytes"] == nil || metrics["computed_references"].(float64) < 1 {
		t.Fatal(metrics)
	}
	q.Action = "compare"
	ch := projectCall(t, q)
	counts := ch["counts"].(map[string]any)
	if (counts["changed"] == nil && counts["review"] == nil) || counts["affected"] == nil {
		t.Fatal(ch["counts"])
	}
	q.Action = "lookup"
	q.Profile = false
	all := func() string {
		res := projectCall(t, q, AnalyzeInput{MaxResults: 500, MaxOutputChars: hardAnalyzeOutputChars})
		if res["next_offset"] != nil {
			t.Fatal("comparison incomplete")
		}
		b, _ := json.Marshal(res)
		return string(b)
	}
	before := all()
	q.Action = "index"
	q.Rebuild = true
	full := projectCall(t, q)
	delete(incremental, "profile")
	if !reflect.DeepEqual(full, incremental) {
		t.Fatal(full, incremental)
	}
	q.Action = "lookup"
	if before != all() {
		t.Fatal("different data after full index")
	}
}
