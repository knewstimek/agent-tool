package analyze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knewstimek/gosleigh/pkg/decomp"
)

func TestInspectionSession(t *testing.T) {
	d, err := loadDecompileTarget(filepath.Join("testdata", "pdb", "fixture_x64.exe"), "", false)
	if err != nil {
		t.Fatal(err)
	}
	builds := 0
	d.progress = func(stage string, p *decomp.BuildPreview) {
		if stage == "build" {
			builds++
		}
		if stage == "query" && (p == nil || len(p.Pcode) == 0) {
			t.Error("missing preview")
		}
	}
	q := decomp.Query{View: "dataflow", Opcode: "LOAD", Limit: 1}
	run := func() decompileLine {
		l := d.decompileAssuming("use_node", 0, false, nil, &q)
		if l.Error != "" || l.Inspection == nil || len(l.Inspection.Operations) == 0 {
			t.Fatalf("%s %+v", l.Error, l.Inspection)
		}
		return l
	}
	first := run().Inspection.Operations[0].Output
	q.Opcode = ""
	q.Flow = "def " + first[strings.LastIndexByte(first, '#'):]
	if run().Inspection.Operations[0].Output != first || builds != 1 {
		t.Fatal("expected session reuse")
	}
	d.useNoReturnVerify(true)
	run()
	if builds != 2 {
		t.Fatal("reused after changing options")
	}
	q.Flow = "links"
	run()
	if d.flow != nil || d.links == nil {
		t.Fatal("links retained initial graph")
	}
	q.Opcode = "RETURN"
	if !run().SessionHit || builds != 3 {
		t.Fatal("links not reused")
	}
	q.Opcode = ""
	q.Flow = ""
	run()
	l := d.decompileAssuming("use_node", 1, false, nil, &q)
	if l.ErrorKind != "flow" || l.Partial == nil || !l.Partial.Incomplete || d.flow != nil {
		t.Fatalf("explicit limit ignored: %+v", l)
	}
}

func TestDecompileProfile(t *testing.T) {
	if !retainFlow(300, 199<<20) || retainFlow(300, 200<<20) {
		t.Fatal("heap budget")
	}
	in := AnalyzeInput{FilePath: filepath.Join("testdata", "pdb", "fixture_x64.exe"), Operation: "decompile", VA: "use_node", DecompileProfile: true}
	for _, mode := range []string{"c", "summary", "dataflow"} {
		in.DecompileMode = mode
		p := jsonAnalysis(t, in)
		ok := false
		for _, raw := range p.Rows {
			var r struct {
				Stage  map[string]int64 `json:"stage_us"`
				Review []string         `json:"review_reasons"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if len(r.Stage) == 0 {
				continue
			}
			if _, found := r.Stage["build"]; !found {
				t.Fatalf("%s missing stage: %v", mode, r.Stage)
			}
			if mode == "summary" && (!strings.Contains(string(raw), `"confidence":"limited"`) || !strings.Contains(strings.Join(r.Review, ","), "unresolved_jumps")) {
				t.Fatal("missing review reason")
			}
			ok = true
		}
		if !ok {
			t.Fatalf("no timing for %s", mode)
		}
	}
}

func TestInspectionQuestions(t *testing.T) {
	in := AnalyzeInput{FilePath: filepath.Join("testdata", "pdb", "fixture_x64.exe"), Operation: "decompile", VA: "use_node"}
	ask := func(question, mode, mnemonic, query string) []json.RawMessage {
		in.DecompileMode, in.Mnemonic, in.Query = mode, mnemonic, query
		p := jsonAnalysis(t, in)
		if len(p.Rows) == 0 {
			t.Fatal(question)
		}
		return p.Rows
	}
	check := func(rows []json.RawMessage, n int, fields ...string) {
		t.Helper()
		if len(rows) != n {
			t.Fatalf("expected %d rows, got %d", n, len(rows))
		}
		for _, f := range fields {
			if !strings.Contains(string(rows[0]), f) {
				t.Fatalf("missing %s: %.400s", f, rows[0])
			}
		}
	}
	check(ask("How many reads and returns are there?", "summary", "", ""), 1, `"loads":5`, `"returns":1`, `"unresolved_jumps":1`)
	rows := ask("Where is the first read?", "dataflow", "LOAD", "")
	check(rows, 5, `"rva":"0x107d"`, "RCX:8#", "+ 0x24:8")
	var v struct {
		ID string `json:"value_id"`
	}
	if json.Unmarshal(rows[0], &v) != nil || v.ID == "" {
		t.Fatal("no value identifier")
	}
	check(ask("Which operation defines this value?", "dataflow", "", "def "+v.ID), 1, `"opcode":"LOAD"`, `"value_id":"`+v.ID+`"`)
	check(ask("Which operations consume it?", "dataflow", "", "uses "+v.ID), 1, `"opcode":"COPY"`, `"output":"EAX:4#`)
	check(ask("Which inputs supply its address?", "dataflow", "INPUT", "origin "+v.ID), 1, `"output":"RCX:8#`)
	check(ask("What is the recovered return expression?", "dataflow", "RETURN", "links"), 1, `"returns":["LOAD:4`, "0x20:8")
}

func TestInspectionPDBIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.pdb")
	req := decompileRequest{Path: strings.TrimSuffix(path, ".pdb") + ".exe", PDBPath: path}
	auto := decompileRequest{Path: req.Path}
	key, implicit := workerKey(req), workerKey(auto)
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if workerKey(req) == key || workerKey(auto) == implicit {
		t.Fatal("missed symbol change")
	}
}

func TestDecompileProgress(t *testing.T) {
	p := workerProgress{}
	preview := &decomp.BuildPreview{Instructions: 17, Blocks: 3, Pcode: []string{"0x10: COPY"}}
	step := decompileLine{Kind: "progress", Target: "f", FailedStage: "analysis", Partial: preview}
	if p.accept(&step) {
		t.Fatal("progress leaked into results")
	}
	lines, reason := p.abort([]decompileLine{{Kind: "load"}}, "timed out after 1s")
	out := formatDecompile(AnalyzeInput{}, []string{"f"}, lines, reason, 0)
	if !strings.Contains(out, "failed_stage=analysis") || !strings.Contains(out, "17 instructions") || lines[1].ErrorKind != "timeout" {
		t.Fatal(out)
	}
	l := decompileLine{Kind: "fatal", Target: "f", ErrorKind: "memory", Error: "limit"}
	if !p.accept(&l) || l.Partial != preview || l.FailedStage != "analysis" {
		t.Fatal(l)
	}
	p.accept(&step)
	p.accept(&decompileLine{Kind: "result", Target: "f"})
	if left, _ := p.abort(nil, "worker exited"); len(left) != 0 {
		t.Fatal("completed target became fatal")
	}
	v := &analysisView{}
	formatDecompile(AnalyzeInput{view: v}, []string{"f"}, []decompileLine{{Kind: "fatal", ErrorKind: "load", Error: "load failed"}}, "", 0)
	if len(v.rows) != 1 || !strings.Contains(string(v.rows[0]), `"failed_stage":"load"`) {
		t.Fatalf("%s", v.rows)
	}
}
