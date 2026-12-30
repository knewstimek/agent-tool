package analyze

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knewstimek/gosleigh/pkg/decomp"
)

func TestDecompileBuildFailureCounts(t *testing.T) {
	old := decompileRunner
	defer func() { decompileRunner = old }()
	decompileRunner = func(ctx context.Context, req decompileRequest, d time.Duration) ([]decompileLine, string) {
		req.MaxInstructions = 1
		return old(ctx, req, d)
	}
	out := filepath.Join(t.TempDir(), "failed.jsonl")
	var log bytes.Buffer
	if code := RunDecompileAll([]string{"-j", "1", "-limit", "4", "-o", out, filepath.Join("testdata", "pdb", "fixture_x64.exe")}, &log); code != 0 {
		t.Fatal(log.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	n := bytes.Count(data, []byte(`"failed_stage":"build"`))
	if n == 0 || !strings.Contains(log.String(), fmt.Sprintf("flow/build: %d", n)) || bytes.Count(data, []byte(`"incomplete":true`)) != n {
		t.Fatalf("unexpected failures: %s\n%s", log.String(), data)
	}
}

func TestDecompileFailureDiagnostics(t *testing.T) {
	preview := &decomp.BuildPreview{Instructions: 12, Blocks: 3, Pcode: []string{"0x10: COPY"}}
	lines := []decompileLine{
		{Kind: "load"},
		{Kind: "result", Target: "0x10", ErrorKind: "engine", Error: "failed", FailedStage: "print", Partial: preview},
		{Kind: "fatal", Target: "0x20", ErrorKind: "memory", Error: "limit"},
	}
	targets := []string{"0x10", "0x20", "0x30"}
	out := formatDecompile(AnalyzeInput{}, targets, lines, "", 0)
	for _, want := range []string{"failed_stage=print", "12 instructions, 3 blocks", "0x10: COPY"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
	v := &analysisView{}
	formatDecompile(AnalyzeInput{view: v}, targets, lines, "", 0)
	var row corpusEntry
	for _, raw := range v.rows {
		if bytes.Contains(raw, []byte(`"failed_stage"`)) {
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
		}
	}
	if row.FailedStage != "print" || row.Partial == nil || row.Partial.Blocks != 3 || row.ErrorKind != "engine" {
		t.Fatalf("bad JSON: %+v", row)
	}

	old := decompileRunner
	defer func() { decompileRunner = old }()
	decompileRunner = func(context.Context, decompileRequest, time.Duration) ([]decompileLine, string) { return lines, "" }
	var entries []corpusEntry
	n, isolate := corpusBatch(context.Background(), decompileRequest{}, []uint64{16, 32, 48}, 1, func(e corpusEntry) { entries = append(entries, e) })
	if n != 2 || isolate || len(entries) != 2 || entries[0].Partial != preview || entries[0].FailedStage != "print" || entries[1].ErrorKind != "memory" {
		t.Fatalf("unexpected batch %d %v %+v", n, isolate, entries)
	}
}

// decompile-all writes one entry per function and resumes a partial file
// without repeating the functions it already holds.
func TestDecompileAllCorpus(t *testing.T) {
	exe := filepath.Join("testdata", "pdb", "fixture_x64.exe")
	out := filepath.Join(t.TempDir(), "corpus.jsonl")
	var log bytes.Buffer
	if code := RunDecompileAll([]string{"-profile", "-j", "2", "-limit", "4", "-o", out, exe}, &log); code != 0 {
		t.Fatalf("exit %d:\n%s", code, log.String())
	}
	// A failed entry is retried on resume, and a line cut off by a killed
	// run is dropped instead of being joined with the next append.
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	first, rest, _ := bytes.Cut(data, []byte("\n"))
	var e0 corpusEntry
	if err := json.Unmarshal(first, &e0); err != nil {
		t.Fatal(err)
	}
	if len(e0.StageUS) == 0 || !strings.Contains(log.String(), "stage_us=") {
		t.Fatal("missing batch profile")
	}
	failedLine, _ := json.Marshal(corpusEntry{Entry: e0.Entry, Error: "timed out after 1s"})
	data = append(append(append(failedLine, '\n'), rest...), `{"entry":"0x14`...)
	if err := os.WriteFile(out, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := RunDecompileAll([]string{"-j", "2", "-o", out, exe}, &log); code != 0 {
		t.Fatalf("resume exit %d:\n%s", code, log.String())
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := map[string]bool{}
	named := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	for sc.Scan() {
		var e corpusEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("bad line %q: %v", sc.Text(), err)
		}
		if seen[e.Entry] {
			t.Errorf("%s written twice", e.Entry)
		}
		seen[e.Entry] = true
		if e.Error != "" {
			t.Errorf("%s: %s", e.Entry, e.Error)
		}
		if e.Name == "use_node" && strings.Contains(e.C, "use_node(Node *n, Color c)") {
			named = true
		}
	}
	if len(seen) <= 4 || !named {
		t.Errorf("%d entries, use_node found: %v\n%s", len(seen), named, log.String())
	}
	if !strings.Contains(log.String(), "3 already in") || !strings.Contains(log.String(), "1 failed before, retried") {
		t.Errorf("resume did not skip the finished functions and retry the failed one:\n%s", log.String())
	}
	if !seen[e0.Entry] {
		t.Errorf("failed entry %s was not retried", e0.Entry)
	}
}

func TestDecompileAllRejectsInvalidMetadata(t *testing.T) {
	var log bytes.Buffer
	code := RunDecompileAll([]string{"-pdb", "none", "-il2cpp-signatures", filepath.Join(t.TempDir(), "missing.dat"), "-o", filepath.Join(t.TempDir(), "out.jsonl"), filepath.Join("testdata", "pdb", "fixture_x64.exe")}, &log)
	if code != 1 || !strings.Contains(log.String(), "error:") {
		t.Fatalf("invalid metadata did not fail before scheduling: exit=%d %s", code, log.String())
	}
}
