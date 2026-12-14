package analyze

import "testing"

func TestProjectResultEvidence(t *testing.T) {
	storeTemp(t)
	path := rangeFixture(t, delayImportBytes())
	other := rangeFixture(t, exportingDLL(0x8664, "Sample"))
	diff := jsonAnalysis(t, AnalyzeInput{Operation: "bin_diff", FilePath: path, FilePathB: other, PEOptions: []string{"delay", "exports"}})
	storeCall(t, path, diff.ID, StoreOptions{Action: "save", Name: "sample"}, false)
	registration := projectSetup(t, path)
	q := registration
	q.Action, q.Kind, q.Key = "put", "finding", "item"
	q.Record = &ProjectRecord{Result: "sample", Text: "comparison", Source: "test", Evidence: []string{"exports"}, State: "fact"}
	projectCall(t, q)
	read := func(action string, index int, status string) map[string]any {
		t.Helper()
		query := q
		query.Action = action
		entry := projectRows(projectCall(t, query))[index].(map[string]any)
		if entry["result_status"] != status {
			t.Fatalf("expected %s, got %v", status, entry)
		}
		return entry
	}
	digest := func(path string) string {
		t.Helper()
		hash, err := sourceDigest(path)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	archive, err := globalStorage.archiveFile(path, "result", "sample")
	if err != nil {
		t.Fatal(err)
	}
	initial := digest(archive)
	snapshot := read("records", 0, "linked")["result_snapshot"].(map[string]any)
	if snapshot["archive_sha256"] != initial || snapshot["sha256"] != digest(path) || snapshot["second_sha256"] != digest(other) {
		t.Fatal(snapshot)
	}
	q.Revision = 1
	storeCall(t, path, "", StoreOptions{Action: "delete", Name: "sample"}, false)
	projectFails(t, q, "refresh registration")
	projectCall(t, registration, AnalyzeInput{FilePath: path})
	read("history", 0, "missing")
	next := jsonAnalysis(t, AnalyzeInput{Operation: "hexdump", FilePath: path, Length: 4})
	storeCall(t, path, next.ID, StoreOptions{Action: "save", Name: "sample"}, false)
	projectCall(t, registration, AnalyzeInput{FilePath: path})
	read("records", 0, "replaced")
	projectCall(t, q)
	if read("history", 1, "replaced")["result_snapshot"].(map[string]any)["archive_sha256"] != initial ||
		read("history", 0, "linked")["result_snapshot"].(map[string]any)["archive_sha256"] != digest(archive) {
		t.Fatal("each revision must retain its own archive hash")
	}

	db, err := globalStorage.openProjectDB(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("UPDATE records SET body=json_remove(body,'$.result_snapshot') WHERE revision=1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := read("history", 1, "unverified")["result_snapshot"]; ok {
		t.Fatal("legacy result was silently attributed to the new archive")
	}
}
