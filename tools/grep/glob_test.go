package grep

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestFileFilterForms(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"a.go", "a.md", "a.py", "src/x/b.go"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("needle\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for glob, want := range map[string]int{"*.{go,md}": 3, "src/**/*.go": 1, "*.py": 1, "": 4} {
		r, _, err := Handle(t.Context(), nil, GrepInput{Pattern: "needle", Path: root, Glob: glob, OutputMode: "files_with_matches"})
		if err != nil || r.IsError {
			t.Fatal(glob, err)
		}
		text := r.Content[0].(*mcp.TextContent).Text
		if got := strings.Count(text, ".go") + strings.Count(text, ".md") + strings.Count(text, ".py"); got != want {
			t.Errorf("%q: %d files, want %d: %s", glob, got, want, text)
		}
	}
	if r, _, _ := Handle(t.Context(), nil, GrepInput{Pattern: "needle", Path: root, Glob: "[a-"}); !r.IsError {
		t.Error("invalid glob accepted")
	}
}
