package analyze

import (
	"os"
	"os/exec"
	"testing"
)

func TestProjectRecovery(t *testing.T) {
	if os.Getenv("AGENT_TEST_DB_INTERRUPTION") == "yes" {
		db, err := globalStorage.openProjectDB(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec("DELETE FROM members; DELETE FROM items; DELETE FROM index_state; DELETE FROM records"); err != nil {
			t.Fatal(err)
		}
		os.Exit(12)
	}
	storeTemp(t)
	q := projectSetup(t, projectFixture(t))
	q.Action = "index"
	projectCall(t, q)
	q.Action = "put"
	q.Kind = "task"
	q.Key = "one"
	q.Record = &ProjectRecord{Session: "review", State: "open", Text: "check"}
	projectCall(t, q)
	db, err := globalStorage.openProjectDB(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA application_id=0; PRAGMA user_version=0; DROP TABLE chunks"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	q.Action = "open"
	if summary := projectCall(t, q); summary["open_tasks"] != float64(1) {
		t.Fatal(summary)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestProjectRecovery$")
	cmd.Env = append(os.Environ(), "AGENT_TEST_DB_INTERRUPTION=yes")
	if raw, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 12 {
		t.Fatalf("%v %.300s", err, raw)
	}
	summary := projectCall(t, q)
	if summary["files"] != float64(1) || summary["indexed_versions"] != float64(1) || summary["open_tasks"] != float64(1) {
		t.Fatal(summary)
	}
	q.Action = "index"
	q.Rebuild = true
	projectCall(t, q)
	db, err = globalStorage.openProjectDB(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	projectFails(t, q, "unsupported project database")
}
