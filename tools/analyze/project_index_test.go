package analyze

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

func projectFixture(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs("testdata/pdb/fixture_x64.exe")
	if err != nil {
		t.Fatal(err)
	}
	return path
}
func TestProjectIndexChild(t *testing.T) {
	if os.Getenv("AGENT_TEST_REOPEN_INDEX") == "" {
		t.Skip("child only")
	}
	q := ProjectOptions{Name: "demo", Action: "index", Member: 1, Profile: true}
	hit := projectCall(t, q)
	if hit["profile"].(map[string]any)["cache_hit"] != true {
		t.Fatal(hit)
	}
	t.Logf("restart=%v", hit["profile"])
}
func TestProjectIndex(t *testing.T) {
	storeTemp(t)
	q := projectSetup(t, projectFixture(t))
	q.Action = "index"
	q.Profile = true
	a := projectCall(t, q)
	b := projectCall(t, q)
	t.Logf("cold=%v warm=%v", a["profile"], b["profile"])
	if a["profile"].(map[string]any)["cache_hit"] != false || b["profile"].(map[string]any)["cache_hit"] != true {
		t.Fatal(a, b)
	}
	delete(a, "profile")
	delete(b, "profile")
	if !reflect.DeepEqual(a, b) {
		t.Fatal(a, b)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestProjectIndexChild$", "-test.v")
	cmd.Env = append(os.Environ(), "AGENT_TEST_REOPEN_INDEX=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v %.500s", err, output)
	}
	t.Logf("%.400s", output)
	q.Profile = false
	q.Action = "lookup"
	for _, kind := range []string{"function", "symbol", "type", "reference", "string"} {
		q.Kind = kind
		r := projectCall(t, q)
		if len(projectRows(r)) == 0 || r["profile"] != nil {
			t.Fatal(kind, a)
		}
	}
	q.Action = "index"
	q.Profile = true
	q.MinLength = 10
	c := projectCall(t, q)
	if c["profile"].(map[string]any)["cache_hit"] != false || reflect.DeepEqual(c["counts"], a["counts"]) {
		t.Fatal(c)
	}
	q.Symbols = "none"
	d := projectCall(t, q)
	if d["counts"].(map[string]any)["type"] != nil || d["profile"].(map[string]any)["computed_functions"] != float64(0) {
		t.Fatal(d)
	}
	db, err := globalStorage.openProjectDB(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("UPDATE index_state SET engine='old'")
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	d = projectCall(t, q)
	if d["profile"].(map[string]any)["cache_hit"] != false {
		t.Fatal("old tool cached")
	}
	q.Action = "clear_index"
	projectCall(t, q)
	q.Action = "files"
	if len(projectRows(projectCall(t, q))) != 1 {
		t.Fatal("lost membership")
	}
	q.MinLength = 0
	q.Symbols = ""
	q.Profile = false
	q.Action = "index"
	r := projectCall(t, q)
	if !reflect.DeepEqual(r, a) {
		data, _ := json.Marshal(r)
		t.Fatal(a, string(data))
	}
}
