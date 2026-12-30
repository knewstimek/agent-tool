package analyze

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectionQueries(t *testing.T) {
	path := filepath.Join("testdata", "pdb", "fixture_x64.exe")
	base := AnalyzeInput{FilePath: path, Operation: "decompile", VA: "use_node", MaxOutputChars: 100000}
	in := base
	in.DecompileMode = "summary"
	p := jsonAnalysis(t, in)
	if p.Total != 1 || len(p.Rows) != 1 {
		t.Fatalf("summary: %+v", p)
	}
	var s struct {
		Instructions, Blocks int
		VA, RVA, Name        string
	}
	if err := json.Unmarshal(p.Rows[0], &s); err != nil || s.Instructions < 2 || s.Blocks < 1 || s.Name != "use_node" || s.VA == "" || s.RVA == "" {
		t.Fatalf("bad summary: %s", p.Rows[0])
	}
	in.VA = ""
	in.FromResult = p.ID
	in.DecompileMode = "cfg"
	cfg := jsonAnalysis(t, in)
	if cfg.Total != s.Blocks || !strings.Contains(string(cfg.Rows[0]), "successors") {
		t.Fatalf("cfg: %+v", cfg)
	}
	in.DecompileMode = "dataflow"
	in.FromResult = cfg.ID
	f := jsonAnalysis(t, in)
	if len(f.Rows) < 2 || !strings.Contains(string(f.Rows[0]), "opcode") {
		t.Fatalf("flow: %+v", f)
	}
	in = base
	in.VA = ""
	in.ResultID = f.ID
	in.ResultOptions = &ResultOptions{Filter: []RowCondition{{Field: "opcode", Op: "eq", Value: "RETURN"}}}
	ret := jsonAnalysis(t, in)
	if len(ret.Rows) == 0 || !strings.Contains(string(ret.Rows[0]), "RETURN") {
		t.Fatalf("filter: %+v", ret)
	}
	in = base
	in.DecompileMode = "pcode"
	in.Mnemonic = "return"
	raw := jsonAnalysis(t, in)
	if len(raw.Rows) == 0 || !strings.Contains(string(raw.Rows[0]), "RETURN") {
		t.Fatalf("raw: %+v", raw)
	}
	in = base
	in.VA = ""
	in.RVA = s.RVA
	in.DecompileMode = "pcode"
	in.Count = 1
	in.AddressFormat = "rva"
	first := jsonAnalysis(t, in)
	if len(first.Rows) != 1 || !first.Partial || !strings.Contains(string(first.Rows[0]), `"next_start":1`) || strings.Contains(string(first.Rows[0]), `"va":`) {
		t.Fatalf("first: %+v", first)
	}
	in.Offset = 1
	next := jsonAnalysis(t, in)
	if len(next.Rows) != 1 || !strings.Contains(string(next.Rows[0]), `"index":1`) {
		t.Fatalf("next: %+v", next)
	}
	in = base
	in.VA = ""
	in.FromResult = ret.ID
	in.DecompileMode = "c"
	c := jsonAnalysis(t, in)
	found := false
	for _, row := range c.Rows {
		var fn struct{ Code, Name string }
		if json.Unmarshal(row, &fn) == nil && fn.Name == "use_node" && fn.Code != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing C in %d rows", len(c.Rows))
	}
	for _, mode := range []string{"summary", "cfg", "dataflow", "pcode"} {
		in = base
		in.DecompileMode = mode
		result, out, err := Handle(t.Context(), nil, in)
		if err != nil || result.IsError || !strings.Contains(out.Result, "["+mode+"]") {
			t.Fatalf("%s: %v %.300s", mode, err, out.Result)
		}
	}
}

func TestInspectionFlow(t *testing.T) {
	in := AnalyzeInput{FilePath: filepath.Join("testdata", "pdb", "fixture_x64.exe"), Operation: "decompile", VA: "use_node", DecompileMode: "dataflow", Mnemonic: "LOAD", Count: 1}
	first := jsonAnalysis(t, in)
	var r struct {
		ID         string `json:"value_id"`
		Expression string
	}
	if len(first.Rows) != 1 || json.Unmarshal(first.Rows[0], &r) != nil || !strings.HasPrefix(r.ID, "#") || r.Expression == "" {
		t.Fatalf("load: %.300s", first.Rows)
	}
	in.Mnemonic = ""
	in.Count = 0
	for _, q := range []string{"def ", "uses ", "value ", "origin "} {
		in.Query = q + r.ID
		page := jsonAnalysis(t, in)
		if len(page.Rows) == 0 || q == "def " && page.Total != 1 || q == "value " && page.Total < 2 {
			t.Fatalf("%s: %d", in.Query, page.Total)
		}
	}
	in.Query = "links"
	in.Mnemonic = "RETURN"
	links := jsonAnalysis(t, in)
	if len(links.Rows) == 0 || !strings.Contains(string(links.Rows[0]), `"inferred":true`) {
		t.Fatal("missing inferred return")
	}
	in.Query = "def " + r.ID
	in.Mnemonic = ""
	result, out, err := Handle(t.Context(), nil, in)
	if err != nil || result.IsError || !strings.Contains(out.Result, "expression="+r.Expression) {
		t.Fatalf("%v %.300s", err, out.Result)
	}
}

func TestInspectionValidation(t *testing.T) {
	for _, in := range []AnalyzeInput{{Query: "links"}, {DecompileMode: "pcode", Query: "links"}, {DecompileMode: "dataflow", Query: "def ?"}} {
		if _, err := inspectionQuery(in); err == nil {
			t.Fatalf("accepted %q", in.Query)
		}
	}
	for _, in := range []AnalyzeInput{{DecompileMode: "bad"}, {DecompileMode: "summary", LineNumbers: true}, {DecompileMode: "cfg", Mnemonic: "LOAD"}, {DecompileMode: "pcode", Count: 4097}} {
		if _, err := inspectionQuery(in); err == nil {
			t.Fatalf("accepted %s", in.DecompileMode)
		}
	}
}
