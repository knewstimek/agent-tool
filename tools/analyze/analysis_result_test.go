package analyze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func jsonAnalysis(t *testing.T, in AnalyzeInput) analysisPage {
	t.Helper()
	in.OutputFormat = "json"
	result, out, err := Handle(t.Context(), nil, in)
	if err != nil || result.IsError {
		t.Fatalf("%s: %v %.220s", in.Operation, err, out.Result)
	}
	var p analysisPage
	if err = json.Unmarshal([]byte(out.Result), &p); err != nil || p.ID == "" || p.Operation != in.Operation || p.Rows == nil {
		t.Fatalf("bad JSON: %v %.220s", err, out.Result)
	}
	if in.MaxOutputChars > 0 && len(out.Result) > in.MaxOutputChars {
		t.Fatalf("budget %d exceeded by %d", in.MaxOutputChars, len(out.Result))
	}
	return p
}

func TestJSONResultPagesAndIsolation(t *testing.T) {
	path := rangeFixture(t, []byte("first long string for paging\x00second long string for paging\x00third long string for paging\x00fourth long string for paging"))
	in := AnalyzeInput{FilePath: path, Operation: "strings", MaxOutputChars: 256}
	page := jsonAnalysis(t, in)
	if page.Next == 0 || page.Total != 4 {
		t.Fatalf("page %+v", page)
	}
	in.ResultID = page.ID
	in.ResultOffset = page.Next
	in.Pattern = "[" // Paging must never execute the operation again.
	next := jsonAnalysis(t, in)
	if next.Offset != page.Next || next.ID != page.ID || next.Total != 4 {
		t.Fatal(next)
	}
	if _, err := globalStorage.lookupView(page.ID, new(mcp.ServerSession), path); err == nil {
		t.Fatal("cross-session access")
	}
	if _, err := globalStorage.lookupView(page.ID, nil, rangeFixture(t, []byte("other"))); err == nil {
		t.Fatal("wrong path accepted")
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	res, _, _ := Handle(t.Context(), nil, in)
	if !res.IsError {
		t.Fatal("reused after file change")
	}
}

func TestJSONRawAndMapped(t *testing.T) {
	path := rangeFixture(t, syntheticPE(0x8664, 0, 0, func(sec []byte) { copy(sec, []byte{0x48, 0x89, 0xd8, 0x90, 0xc3}) }))
	in := AnalyzeInput{Operation: "disassemble", FilePath: path, RVA: "1000", Count: 1, ShowBytes: true}
	p := jsonAnalysis(t, in)
	row := string(p.Rows[0])
	for _, s := range []string{`"va":"0x140001000"`, `"rva":"0x1000"`, `"mnemonic":"mov"`, `"operands":"rax, rbx"`, `"bytes":"4889d8"`} {
		if !strings.Contains(row, s) {
			t.Fatalf("missing %s in %s", s, row)
		}
	}
	in.AddressFormat = "rva"
	rel := jsonAnalysis(t, in)
	if strings.Contains(string(rel.Rows[0]), `"va":`) {
		t.Error(string(rel.Rows[0]))
	}
	dump := jsonAnalysis(t, AnalyzeInput{Operation: "hexdump", FilePath: path, FromResult: rel.ID, Length: 3})
	if !strings.Contains(string(dump.Rows[0]), `"offset":512`) {
		t.Error(string(dump.Rows[0]))
	}
	in.AddressFormat = ""
	in.RVA = ""
	in.VA = "0x140001000"
	_, text, _ := Handle(t.Context(), nil, in)
	in.VA = ""
	in.RVA = "0x1000"
	_, relText, _ := Handle(t.Context(), nil, in)
	if text.Result != relText.Result || json.Valid([]byte(text.Result)) {
		t.Fatalf("legacy responses %q, %q", text.Result, relText.Result)
	}
	off := int64(512)
	in.RVA = ""
	in.Ranges = []DisasmRange{{Offset: &off, Length: 3}, {RVA: "1003", Length: 1}}
	ranges := jsonAnalysis(t, in)
	if len(ranges.Rows) != 2 || strings.Contains(string(ranges.Rows[0]), `"va":`) || !strings.Contains(string(ranges.Rows[1]), `"range_index":1`) {
		t.Fatal(ranges)
	}
	raw := jsonAnalysis(t, AnalyzeInput{Operation: "hexdump", FilePath: path, FromResult: ranges.ID, Length: 3})
	if !strings.Contains(string(raw.Rows[0]), "4889d8") {
		t.Error(raw)
	}
}

func TestJSONFunctionSelection(t *testing.T) {
	path := filepath.Join("testdata", "pdb", "fixture_x64.exe")
	src := jsonAnalysis(t, AnalyzeInput{FilePath: path, Operation: "instruction_search", Mnemonic: "RET", FunctionSummary: &FunctionSummary{}, MaxResults: 1, AddressFormat: "rva"})
	if src.Total < 2 || src.Next != 1 || len(src.Rows) != 1 {
		t.Fatal(src)
	}
	again := jsonAnalysis(t, AnalyzeInput{FilePath: path, Operation: "instruction_search", FromResult: src.ID, FunctionSummary: &FunctionSummary{Show: "RET"}})
	if again.Total != src.Total || !strings.Contains(string(again.Rows[0]), "instructions") {
		t.Fatalf("selection %d, want %d", again.Total, src.Total)
	}
	subset := jsonAnalysis(t, AnalyzeInput{FilePath: path, Operation: "instruction_search", FromResult: src.ID, ResultIndex: 1, Mnemonic: "RET"})
	if subset.Total != src.Total-1 {
		t.Fatal(subset.Total)
	}
	dis := jsonAnalysis(t, AnalyzeInput{FilePath: path, Operation: "disassemble", FromResult: src.ID, Count: 1})
	if !strings.Contains(string(dis.Rows[0]), "mnemonic") {
		t.Error(string(dis.Rows[0]))
	}
	for _, op := range []string{"function_at", "call_graph", "xref", "dataflow_search"} {
		p := jsonAnalysis(t, AnalyzeInput{FilePath: path, Operation: op, FromResult: src.ID, Count: 1})
		if p.Total == 0 {
			t.Error(op)
		}
	}
}

func TestJSONDecompileAndReports(t *testing.T) {
	path := filepath.Join("testdata", "pdb", "fixture_x64.exe")
	p := jsonAnalysis(t, AnalyzeInput{FilePath: path, Operation: "decompile", VA: "use_node", MaxOutputChars: 100000})
	var found bool
	for _, row := range p.Rows {
		if strings.Contains(string(row), `"code":`) && strings.Contains(string(row), `"rva":`) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing structured function")
	}
	for _, op := range []string{"pe_info", "entropy", "pattern_search", "overlay_detect", "imphash"} {
		in := AnalyzeInput{Operation: op, FilePath: path, Pattern: "4D 5A", Section: ".pdata"}
		page := jsonAnalysis(t, in)
		if page.Total == 0 {
			t.Error(op)
		}
	}
}

func TestJSONOperationCoverage(t *testing.T) {
	path := rangeFixture(t, []byte("raw"))
	for op := range validOperations {
		in := AnalyzeInput{FilePath: path, Operation: op, OutputFormat: "json", MaxOutputChars: 4096}
		_, err := prepareAnalysis(&in, op, nil)
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if strings.HasPrefix(op, "annotation_") {
			if in.view != nil {
				t.Fatalf("changed native annotation output: %s", op)
			}
		} else if in.view == nil {
			t.Errorf("missing JSON output: %s", op)
		}
	}
}

func TestJSONPEAndReuse(t *testing.T) {
	path := filepath.Join("testdata", "pdb", "fixture_x64.exe")
	page := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: path, Section: ".pdata", MaxOutputChars: 100000})
	var rva string
	for _, data := range page.Rows {
		var row resultRow
		if err := json.Unmarshal(data, &row); err != nil {
			t.Fatal(err)
		}
		if row["kind"] == "function" {
			rva, _ = row["rva"].(string)
			break
		}
	}
	if rva == "" {
		t.Fatal("no structured .pdata entry")
	}
	for _, op := range []string{"function_at", "follow_ptr", "struct_layout", "hexdump", "call_graph", "xref"} {
		in := AnalyzeInput{FilePath: path, Operation: op, RVA: rva, Count: 1, Length: 16}
		if op == "xref" {
			in.TargetEndVA = "rva:" + rva
		}
		if p := jsonAnalysis(t, in); p.Total == 0 {
			t.Error(op)
		}
	}
	in := AnalyzeInput{FilePath: path, Operation: "instruction_search", FromResult: page.ID, FunctionSummary: &FunctionSummary{Show: "CALL", Limit: 1}}
	if p := jsonAnalysis(t, in); p.Total == 0 {
		t.Fatal("no reusable entries")
	}
}

func TestJSONBadInputs(t *testing.T) {
	for _, in := range []AnalyzeInput{
		{Operation: "disassemble", RVA: "1000", VA: "1000"},
		{Operation: "hexdump", RVA: "100000000"},
		{Operation: "disassemble", RVA: "1000,1001"},
		{Operation: "strings", OutputFormat: "csv"},
		{Operation: "strings", OutputFormat: "json", AddressFormat: "bad"},
		{Operation: "strings", FromResult: "missing"},
		{Operation: "annotation_set", ResultID: "never"},
		{Operation: "decompile", ResultID: "never"},
	} {
		in.FilePath = filepath.Join("testdata", "pdb", "fixture_x64.exe")
		if in.OutputFormat == "" {
			in.OutputFormat = "json"
		}
		result, out, _ := Handle(t.Context(), nil, in)
		if in.OutputFormat == "json" && !json.Valid([]byte(out.Result)) {
			t.Errorf("%s returned non-JSON error", in.Operation)
		}
		if !result.IsError {
			t.Error(in.Operation)
		}
	}
}
