package analyze

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestProjectStringSuffix(t *testing.T) {
	storeTemp(t)
	prefix := strings.Repeat("a", 140000)
	path := rangeFixture(t, []byte(prefix+"X"))
	q := projectSetup(t, path)
	q.Action = "index"
	projectCall(t, q)
	if err := os.WriteFile(path, []byte(prefix+"Y"), 0600); err != nil {
		t.Fatal(err)
	}
	q.Action = "register"
	q.Member = int64(projectCall(t, q, AnalyzeInput{FilePath: path})["member"].(float64))
	q.Action = "index"
	q.MinLength = 8
	projectCall(t, q)
	q.Action = "compare"
	q.Kind = "string"
	projectFails(t, q, "incompatible string indexes")
	q.Action = "index"
	q.MinLength = 4
	projectCall(t, q)
	q.Action = "compare"
	changes := projectCall(t, q)
	if changes["counts"].(map[string]any)["changed"] != float64(1) {
		t.Fatal(changes["counts"])
	}
}
func TestProjectBatchInherits(t *testing.T) {
	storeTemp(t)
	data := append([]byte("short\x00long long string\x00"), []byte{0xc7, 0xd1, 0xb1, 0xdb, 0}...)
	q := projectSetup(t, rangeFixture(t, data))
	q.Action = "index"
	q.MinLength = 10
	q.Symbols = "none"
	projectCall(t, q)
	q.Action = "batch"
	q.MinLength = 0
	q.Symbols = ""
	q.Jobs = []ProjectJob{{ID: "a", Kind: "string"}}
	if got := projectCall(t, q)["jobs"].([]any)[0].(map[string]any)["total"]; got != float64(1) {
		t.Fatal("lost min_length", got)
	}
	q.Action = "index"
	q.MinLength = 2
	q.Symbols = "none"
	projectCall(t, q, AnalyzeInput{Encoding: "ascii,cp949"})
	q.Action = "batch"
	q.MinLength = 0
	q.Symbols = ""
	q.Profile = true
	q.Jobs[0].Query = "한글"
	output := projectCall(t, q)
	data, _ = json.Marshal(output)
	for _, text := range []string{`"value":"한글"`, `"encoding":"cp949"`, `"cache_hit":true`, `"length":4`} {
		if !strings.Contains(string(data), text) {
			t.Fatal(string(data))
		}
	}
}
func TestProjectWideTextBoundary(t *testing.T) {
	storeTemp(t)
	raw := append(make([]byte, 128*1024-2), encodeUTF16LE("테스트😀")...)
	path := rangeFixture(t, raw)
	q := projectSetup(t, path)
	q.Action = "index"
	projectCall(t, q, AnalyzeInput{Encoding: "utf16le"})
	q.Kind = "string"
	q.Action = "lookup"
	rows := projectRows(projectCall(t, q))
	if len(rows) != 1 {
		t.Fatal(len(rows))
	}
	hit := rows[0].(map[string]any)["data"].(map[string]any)
	if hit["value"] != "테스트😀" || hit["length"] != float64(10) || hit["chars"] != float64(4) {
		t.Fatal(hit)
	}
}
func TestConcurrentIndexSettings(t *testing.T) {
	storeTemp(t)
	q := projectSetup(t, projectFixture(t))
	q.Action = "index"
	original := projectCall(t, q)["counts"].(map[string]any)
	gate := make(chan struct{})
	done := make(chan error, 2)
	for _, custom := range []bool{false, true} {
		go func() {
			opt := q
			if custom {
				opt.MinLength = 80
			} else {
				opt.Symbols = "none"
			}
			<-gate
			res, out, err := Handle(t.Context(), nil, AnalyzeInput{Operation: "project", Project: &opt})
			if err == nil && res.IsError {
				err = fmt.Errorf("index failed: %s", out.Result)
			}
			done <- err
		}()
	}
	close(gate)
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	db, err := globalStorage.openProjectDB(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var minLen, n, types int
	var sym string
	err = db.QueryRow("SELECT minlen,symbols,(SELECT count(*) FROM items WHERE kind='string'),(SELECT count(*) FROM items WHERE kind='type') FROM index_state WHERE member=?", q.Member).Scan(&minLen, &sym, &n, &types)
	if err != nil {
		t.Fatal(err)
	}
	if (sym == "none") != (types == 0) || (minLen == 4) != (float64(n) == original["string"]) {
		t.Fatalf("settings mismatch: min=%d strings=%d symbol=%s types=%d", minLen, n, sym, types)
	}
}
func TestProjectAnonymousAddress(t *testing.T) {
	changes := matchItems([]*indexedItem{{Key: "100", Digest: "old", function: true}}, []*indexedItem{{Key: "100", Digest: "new", function: true}})
	if len(changes) != 1 || changes[0].State != "review" {
		t.Fatal(changes)
	}
}
