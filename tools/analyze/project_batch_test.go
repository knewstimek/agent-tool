package analyze

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
)

func TestProjectBatch(t *testing.T) {
	storeTemp(t)
	q := projectSetup(t, projectFixture(t))
	q.Action = "batch"
	q.Profile = true
	q.Jobs = []ProjectJob{
		{ID: "functions", Kind: "function", Summary: true},
		{ID: "bad", Kind: "absent"},
		{ID: "refs", Kind: "reference", From: "functions", FromKey: "key", Match: "source"},
		{ID: "subset", From: "functions", Kind: "function", MaxResults: 1},
		{ID: "strings", Kind: "string", MaxChars: 100},
		{ID: "all_refs", Kind: "reference"},
		{ID: "blocked", From: "bad"},
	}
	v := projectCall(t, q)
	jobs := v["jobs"].([]any)
	job := func(i int) map[string]any { return jobs[i].(map[string]any) }
	if job(1)["status"] != "error" || job(6)["status"] != "error" || job(0)["rows"] != nil || job(2)["total"].(float64) < 1 || job(3)["partial"] != true || len(job(3)["rows"].([]any)) != 1 || job(4)["partial"] != true || job(5)["elapsed_us"] == nil {
		t.Fatal(v)
	}
	q.Action = "lookup"
	q.Kind = "reference"
	r := projectCall(t, q)
	if !reflect.DeepEqual(job(5)["rows"], r["rows"]) {
		t.Fatal("batch and individual differ")
	}
	q.Action = "batch"
	q.Profile = false
	for i := range q.Jobs {
		q.Jobs[i].MaxChars = 1
	}
	v = projectCall(t, q, AnalyzeInput{MaxOutputChars: 3000})
	for _, x := range v["jobs"].([]any) {
		if x.(map[string]any)["elapsed_us"] != nil {
			t.Fatal("unexpected metrics")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out := &jobOutput{result: resultRow{}}
	q.Jobs[0].execute(ctx, nil, out, nil, true)
	if out.result["status"] != "cancelled" {
		t.Fatal(out.result)
	}
}
func TestProjectLibraryEvidence(t *testing.T) {
	storeTemp(t)
	q := projectSetup(t, rangeFixture(t, delayImportBytes()))
	q.Action = "index"
	projectCall(t, q)
	q.Action = "lookup"
	q.Kind = "library"
	r := projectRows(projectCall(t, q))
	if len(r) != 1 {
		b, _ := json.Marshal(r)
		t.Fatal(string(b))
	}
	item := r[0].(map[string]any)["data"].(map[string]any)
	if item["module"] != "delay.dll" || item["review"] != true {
		t.Fatal(item)
	}
	for _, name := range []string{"ucrtbase.dll", "vcruntime140_1.dll", "mscoree.dll", "libc.so.6"} {
		if libraryEvidence(name, "test")["review"] != false {
			t.Fatal(name)
		}
	}
	if libraryEvidence("user-mscoree.dll", "test")["review"] != true {
		t.Fatal("overmatch")
	}
}
