package analyze

import (
	"fmt"
	"strings"
	"testing"
)

func TestDerivedFields(t *testing.T) {
	r := resultRow{"bytes": "18446744073709551615", "n": "2", "name": "가나다"}
	q := ResultOptions{Derive: []DerivedColumn{
		{Name: "total", Op: "add", Args: []string{"bytes", "n"}},
		{Name: "delta", Op: "sub", Args: []string{"total", "bytes"}},
		{Name: "size", Op: "mul", Args: []string{"delta", "=1024"}},
		{Name: "kb", Op: "convert", Args: []string{"size", "=B", "=KiB"}},
		{Name: "first", Op: "slice", Args: []string{"name", "=0", "=1"}},
		{Name: "label", Op: "concat", Args: []string{"first", "= ", "kb"}},
		{Name: "chosen", Op: "if", When: &RowCondition{"kb", "eq", "2"}, Args: []string{"label", "=other"}},
	}}
	if err := q.derive([]resultRow{r}); err != nil || r["chosen"] != "가 2" || r["total"] != "18446744073709551617" {
		t.Fatal(r, err)
	}
	if _, err := (DerivedColumn{Op: "div", Args: []string{"bytes", "=0"}}).evaluate(r); err == nil {
		t.Fatal("division by zero")
	}
	for _, unit := range []string{"unix_s", "unix_ms", "unix_us", "unix_ns"} {
		got, err := displayTime("0", unit, "UTC", "America/Los_Angeles")
		if err != nil || got != "1969-12-31T16:00:00-08:00" {
			t.Fatal(got, err)
		}
	}
	got, err := displayTime("2025-01-01 00:00:00", "wall", "Asia/Seoul", "UTC")
	if err != nil || got != "2024-12-31T15:00:00Z" {
		t.Fatal(got, err)
	}
	for _, s := range []string{"2025-03-09 02:30:00", "2025-11-02 01:30:00"} {
		if _, err := displayTime(s, "wall", "America/New_York", "UTC"); err == nil {
			t.Fatal(s)
		}
	}
	if _, err := displayTime("2025-01-01 00:00:00", "wall", "", "UTC"); err == nil {
		t.Fatal("unspecified zone")
	}
}
func TestStats(t *testing.T) {
	q := ResultOptions{Aggregate: []string{"count", "sum:x", "avg:x", "median:x", "stddev:x", "p90:x", "frequency:x", "histogram:x:2", "unique:x", "missing_rate:x", "null_rate:x"}}
	got, err := q.group([]resultRow{{"x": -1}, {"x": 3}, {"x": nil}, {}})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"count": "4", "sum:x": "2", "avg:x": "1", "median:x": "1", "stddev:x": "2", "p90:x": "3", "unique:x": "2", "missing_rate:x": "0.25", "null_rate:x": "0.25", "frequency:x": "map[-1:1 3:1]", "histogram:x:2": "map[-2:1 2:1]"} {
		if fmt.Sprint(got[0][k]) != v {
			t.Fatal(k, got)
		}
	}
	empty, err := q.group(nil)
	if err != nil || empty[0]["count"] != 0 || empty[0]["avg:x"] != nil {
		t.Fatal(empty, err)
	}
	path := rangeFixture(t, []byte("abcd\x00efghij\x00"))
	in := AnalyzeInput{Operation: "strings", FilePath: path, ResultOptions: &ResultOptions{Derive: []DerivedColumn{{Name: "half", Op: "div", Args: []string{"chars", "=2"}}}, Aggregate: []string{"avg:half", "median:half"}}}
	for _, n := range []int{1, 10} {
		in.MaxResults = n
		p := jsonAnalysis(t, in)
		if !strings.Contains(string(p.Rows[0]), `"avg:half":"2.5"`) {
			t.Fatal(p)
		}
	}
}
