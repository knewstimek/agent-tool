package analyze

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func TestRowSummarySize(t *testing.T) {
	p := rangeFixture(t, syntheticPE(0x8664, 0, 0, func(b []byte) {
		for i := range 64 {
			b[i] = byte(i % 4)
		}
	}))
	in := AnalyzeInput{Operation: "pe_read", FilePath: p, OutputFormat: "json", MaxResults: 16, Reads: []PERead{{RVA: "1000", Types: "u8", Count: 64}}}
	run := func(q AnalyzeInput) (int, int, int) {
		size := 0
		for calls := 1; calls <= 5; calls++ {
			result, out, err := Handle(t.Context(), nil, q)
			if err != nil || result.IsError {
				t.Fatal(err, out.Result)
			}
			size += len(out.Result)
			var page analysisPage
			if err := json.Unmarshal([]byte(out.Result), &page); err != nil {
				t.Fatal(err)
			}
			if page.Next == 0 {
				return size, calls, page.Total
			}
			q.ResultOffset = page.Next
			q.ResultID = page.ID
		}
		t.Fatal("too many pages")
		return 0, 0, 0
	}
	full, calls, total := run(in)
	in.ResultOptions = &ResultOptions{GroupBy: []string{"values.0"}}
	reduced, n, groups := run(in)
	if calls != 4 || total != 64 || groups != 4 || n != 1 || full <= reduced {
		t.Fatal(full, calls, total, reduced, n, groups)
	}
	t.Logf("response bytes/calls: %d/%d -> %d/%d", full, calls, reduced, n)
}
func TestStoredQueryLimits(t *testing.T) {
	p := rangeFixture(t, []byte("same1\x00same1\x00same2"))
	src := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: p, MaxResults: 1})
	got := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: p, ResultID: src.ID, ResultOptions: &ResultOptions{Filter: []RowCondition{{Field: "unused", Op: "exists"}, {Field: "value", Op: "contains", Value: "same"}}, Any: true}})
	if !got.Partial || got.Total != 1 || got.ID == src.ID {
		t.Fatal(got)
	}
	empty := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: p, ResultID: src.ID, ResultOptions: &ResultOptions{Filter: []RowCondition{{Field: "unused", Op: "ne", Value: "x"}}}})
	if empty.Total != 0 || !empty.Partial {
		t.Fatal(empty)
	}
	all := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: p, MaxResults: 1, ResultOptions: &ResultOptions{GroupBy: []string{"value"}, Sort: []string{"-count"}}})
	if all.Total != 2 || !strings.Contains(string(all.Rows[0]), `"count":2`) {
		t.Fatal(all)
	}
}
func TestRowOptions(t *testing.T) {
	p := rangeFixture(t, syntheticPE(0x8664, 0, 0, func(b []byte) {
		for i, v := range []uint64{9, 10, 10, ^uint64(0)} {
			binary.LittleEndian.PutUint64(b[i*8:], v)
		}
	}))
	in := AnalyzeInput{Operation: "pe_read", FilePath: p, Reads: []PERead{{RVA: "1000", Types: "u64", Count: 4}}, MaxResults: 1}
	src := jsonAnalysis(t, in)
	in.ResultID = src.ID
	in.Reads = nil
	in.ResultOptions = &ResultOptions{Filter: []RowCondition{{"values.0", "ge", "10"}, {"values.0", "le", "18446744073709551615"}}, Aggregate: []string{"count", "sum:values.0", "min:values.0", "max:values.0"}}
	a := jsonAnalysis(t, in)
	if a.Matched == nil || *a.Matched != 3 || !strings.Contains(string(a.Rows[0]), "18446744073709551635") || !strings.Contains(string(a.Rows[0]), `"min:values.0":"10"`) {
		t.Fatal(a)
	}
	in.ResultOptions = &ResultOptions{GroupBy: []string{"values.0"}, Sort: []string{"-count"}}
	g := jsonAnalysis(t, in)
	in.MaxResults = 10
	wide := jsonAnalysis(t, in)
	if wide.Total != g.Total || string(wide.Rows[0]) != string(g.Rows[0]) || len(wide.Rows) != 3 {
		t.Fatal("grouping depends on page size")
	}
	in.MaxResults = 1
	if g.Total != 3 || !strings.Contains(string(g.Rows[0]), `"count":2`) {
		t.Fatal(g)
	}
	in.ResultOptions = &ResultOptions{Distinct: []string{"values.0"}, Sort: []string{"-values.0"}, Top: 2, Select: []string{"index"}, Summary: true}
	d := jsonAnalysis(t, in)
	if len(d.Rows) != 0 || d.Total != 2 {
		t.Fatal(d)
	}
	page := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: p, ResultID: d.ID})
	if string(page.Rows[0]) != `{"index":3}` {
		t.Fatal(page)
	}
	for op, want := range map[string]int{"union": 4, "intersection": 2, "difference": 2} {
		in.ResultOptions = &ResultOptions{Set: op, Other: d.ID, Keys: []string{"index"}}
		if got := jsonAnalysis(t, in); got.Total != want {
			t.Fatal(op, got)
		}
	}
	in.ResultOptions = &ResultOptions{Rows: []string{"2-3", "1"}}
	if got := jsonAnalysis(t, in); got.Total != 3 {
		t.Fatal(got)
	}
	b := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: p, FromResult: src.ID, Reads: []PERead{{Types: "u8", Stride: 1010, Count: 2}}, ResultOptions: &ResultOptions{SourceRows: []string{"3", "0"}}})
	if !b.Partial || b.Total != 3 || !strings.Contains(string(b.Rows[0]), "error") || !strings.Contains(string(b.Rows[2]), `"source_index":0`) {
		t.Fatal(b)
	}
}
