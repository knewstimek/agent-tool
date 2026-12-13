package analyze

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func summaryFixture() *searchBinary {
	code := []byte{
		0xe8, 0, 0, 0, 0, 0x8b, 0x41, 0x10, 0x8b, 0x41, 0x20, 0x39, 0xc1, 0xff, 0xd0, 0xc3,
		0x8b, 0x41, 0x10, 0xc3, 0x8b, 0x41, 0x20,
		0x8b, 0x41, 0x20, 0xc3,
		0x80, 0x61, 0x10, 0x7f, 0x8b, 0x44, 0x24, 0x20, 0xc3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1010}, funcRange{begin: 0x1010, end: 0x1017},
		funcRange{begin: 0x1017, end: 0x101b}, funcRange{begin: 0x101b, end: 0x1024})
	reach, inter, complete := analyzeInstructionReachability(bin)
	return &searchBinary{bin: bin, reachable: reach, interiors: inter, complete: complete}
}

func renderSummary(t *testing.T, s *searchBinary, in AnalyzeInput) string {
	t.Helper()
	spec, err := parseInstructionSearchSpec(in)
	if err != nil {
		t.Fatal(err)
	}
	f, err := parseSummaryFilter(in, spec)
	if err != nil {
		t.Fatal(err)
	}
	return f.render(in, spec, s)
}

func TestFunctionSummarySelectionAndProjection(t *testing.T) {
	s := summaryFixture()
	in := AnalyzeInput{Displacement: "0x10,0x20", FunctionSummary: &FunctionSummary{Show: "call, CMP", Limit: 1, AllDisplacements: true}}
	out := renderSummary(t, s, in)
	for _, want := range []string{"1 of 1 functions", "rva=0x1000 bytes=16 first=0x140001005", "0x140001000: call", "0x14000100b: cmp", "+1 CALL"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q: %s", want, out)
		}
	}
	if strings.Contains(out, "mov ") || strings.Contains(out, "0x14000100d:") {
		t.Error(out)
	}
	in.FunctionSummary.AllDisplacements = false
	in.FunctionSummary.EntryRVAs = "1000-1010, 1017-101b"
	in.MaxResults = 1
	out = renderSummary(t, s, in)
	if !strings.Contains(out, "1 of 2 functions") || !strings.Contains(out, "result_offset=1") {
		t.Error(out)
	}
	in.ResultOffset = 1
	out = renderSummary(t, s, in)
	if !strings.Contains(out, "rva=0x1017") || strings.Contains(out, ": call") {
		t.Error(out)
	}
	in.MaxResults, in.ResultOffset = 0, 0
	in.FunctionSummary.MaxBytes = 4
	out = renderSummary(t, s, in)
	if !strings.Contains(out, "1 of 1 functions") || !strings.Contains(out, "rva=0x1017") {
		t.Error(out)
	}
}

func TestFunctionSummaryImmediateAndBudget(t *testing.T) {
	s := summaryFixture()
	in := AnalyzeInput{Mnemonic: "and", Immediate: "127", Displacement: "16", FunctionSummary: &FunctionSummary{Show: "AND"}}
	out := renderSummary(t, s, in)
	if !strings.Contains(out, "rva=0x101b") || !strings.Contains(out, ": and ") {
		t.Error(out)
	}
	s.complete = false
	s.bin.symbols[0x14000101b] = strings.Repeat("界", 400)
	in.MaxOutputChars = 256
	out = renderSummary(t, s, in)
	if utf8.RuneCountInString(out) > 256 || !strings.Contains(out, "Partial analysis") {
		t.Error(out)
	}
}

func TestFunctionSummaryChainedFragments(t *testing.T) {
	bin := testSearchBinary([]byte{0x8b, 0x41, 0x10, 0xeb, 0x01, 0xcc, 0x8b, 0x41, 0x20, 0xc3},
		funcRange{begin: 0x1000, end: 0x1005}, funcRange{begin: 0x1006, end: 0x100a, owner: 0x1000})
	reach, inter, complete := analyzeInstructionReachability(bin)
	s := &searchBinary{bin: bin, reachable: reach, interiors: inter, complete: complete}
	in := AnalyzeInput{Displacement: "16,32", FunctionSummary: &FunctionSummary{AllDisplacements: true, Show: "ret"}}
	out := renderSummary(t, s, in)
	if !strings.Contains(out, "rva=0x1000 bytes=9") || !strings.Contains(out, "0x140001009: ret") {
		t.Error(out)
	}
	in.FunctionSummary.MaxBytes = 8
	if out = renderSummary(t, s, in); !strings.Contains(out, "0 of 0 functions") {
		t.Error(out)
	}
}

func TestFunctionSummaryValidation(t *testing.T) {
	for _, f := range []FunctionSummary{{Show: "CALL,"}, {Show: "ADD,add"}, {Limit: 17}, {EntryRVAs: "2000-1000"}, {EntryRVAs: "xyz"}, {MaxBytes: -1}, {AllDisplacements: true}} {
		in := AnalyzeInput{FunctionSummary: &f, Mnemonic: "mov"}
		if _, err := opInstructionSearch(in); err == nil || strings.Contains(err.Error(), "cannot open") {
			t.Errorf("invalid summary %+v: %v", f, err)
		}
	}
	trace := true
	if _, err := opInstructionSearch(AnalyzeInput{FunctionSummary: &FunctionSummary{}, Immediate: "7", TraceValues: &trace}); err == nil || !strings.Contains(err.Error(), "direct matches") {
		t.Error(err)
	}
}
