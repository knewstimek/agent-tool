package analyze

import (
	"os"
	"strings"
	"testing"
)

func TestResultGeneration(t *testing.T) {
	storeTemp(t)
	for _, source := range []string{"primary", "secondary"} {
		t.Run(source, func(t *testing.T) {
			path := rangeFixture(t, delayImportBytes())
			other := rangeFixture(t, exportingDLL(0x8664, "Sample"))
			page := jsonAnalysis(t, AnalyzeInput{Operation: "bin_diff", FilePath: path, FilePathB: other, PEOptions: []string{"delay", "exports"}})
			target := path
			if source == "secondary" {
				target = other
			}
			key := fileIdentity(target)
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			data[len(data)-1] ^= 1
			if err = os.WriteFile(target, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
			if fileIdentity(target) != key {
				t.Fatal("test requires identical size and modification time")
			}
			got := storeCall(t, path, page.ID, StoreOptions{Action: "save", Name: source}, true)
			if !strings.Contains(got, "file changed") {
				t.Fatal(got)
			}
		})
	}
}
