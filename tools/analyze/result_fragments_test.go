package analyze

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLogicalStringQueries(t *testing.T) {
	for _, enc := range []string{"ascii", "utf8,cp949"} {
		text := strings.Repeat("A", 8192)
		path := rangeFixture(t, []byte(text+"\x00short\x00"))
		in := AnalyzeInput{Operation: "strings", FilePath: path, Encoding: enc}
		src := jsonAnalysis(t, in)
		if src.Total != 3 {
			t.Fatal(src.Total)
		}
		in.ResultID = src.ID
		in.ResultOptions = &ResultOptions{GroupBy: []string{"value"}}
		p := jsonAnalysis(t, in)
		var group struct {
			Value string
			Count int
		}
		if err := json.Unmarshal(p.Rows[0], &group); err != nil || group.Value != text || group.Count != 1 || p.Total != 2 {
			t.Fatal(err, len(group.Value), group.Count, p.Total)
		}
		in.ResultOptions = &ResultOptions{Rows: []string{"1", "0"}, Aggregate: []string{"count", "sum:chars"}}
		p = jsonAnalysis(t, in)
		if string(p.Rows[0]) != `{"count":1,"sum:chars":"8192"}` {
			t.Fatal(string(p.Rows[0]))
		}
		in.ResultOptions = &ResultOptions{Join: "inner", Other: src.ID, Keys: []string{"offset"}, Select: []string{"left_index", "right_index"}}
		p = jsonAnalysis(t, in)
		if p.Total != 2 || string(p.Rows[1]) != `{"left_index":2,"right_index":2}` {
			t.Fatal(p)
		}
	}
}
