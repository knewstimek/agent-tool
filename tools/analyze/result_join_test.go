package analyze

import (
	"strings"
	"testing"
)

func TestJoinSelection(t *testing.T) {
	path := rangeFixture(t, syntheticPE(0x8664, 0, 0, func(b []byte) { copy(b, []byte{1, 2, 2, 3, 2, 2, 1}) }))
	in := AnalyzeInput{Operation: "pe_read", FilePath: path, Reads: []PERead{{RVA: "1000", Count: 4, Types: "u8"}}}
	l := jsonAnalysis(t, in)
	in.Reads = []PERead{{RVA: "1004", Count: 3, Fields: []PEReadField{{Name: "id", Type: "u8"}}}}
	r := jsonAnalysis(t, in)
	q := &ResultOptions{Join: "left", Other: r.ID, Keys: []string{"values.0"}, RightKeys: []string{"values.id"}, Rows: []string{"3", "0-2"}}
	in.ResultID = l.ID
	in.Reads = nil
	in.ResultOptions = q
	res := jsonAnalysis(t, in)
	if res.Total != 6 || !strings.Contains(string(res.Rows[0]), `"right":null`) || !strings.Contains(string(res.Rows[0]), `"left_index":3`) || !strings.Contains(string(res.Rows[1]), `"right_index":2`) {
		t.Fatal(res)
	}
	q.Join = "inner"
	q.Derive = []DerivedColumn{{Name: "x", Op: "add", Args: []string{"left.index", "right.index"}}}
	q.Filter = []RowCondition{{"right.values.id", "eq", "2"}}
	q.Aggregate = []string{"count", "sum:x"}
	res = jsonAnalysis(t, in)
	if string(res.Rows[0]) != `{"count":4,"sum:x":"8"}` {
		t.Fatal(res)
	}
}
func TestJoinLimits(t *testing.T) {
	q := ResultOptions{Join: "inner", Keys: []string{"k"}, RightKeys: []string{"k"}}
	v := &analysisView{}
	if n := len(q.joinRows(v, []resultRow{{"k": nil}, {}}, []resultRow{{"k": nil}, {}}, nil, nil)); n != 0 {
		t.Fatal(n)
	}
	rows := make([]resultRow, 101)
	for i := range rows {
		rows[i] = resultRow{"k": "x"}
	}
	if n := len(q.joinRows(v, rows, rows, nil, nil)); n != maxJoinRows || !v.partial {
		t.Fatal(n)
	}
}
