package glob

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPatternForms(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"top.go", "top.md", "src/a.go", "src/a.py", "src/test/b.go", "src/x/test/c.go", "lib/d.go", "node_modules/e.go"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for pattern, want := range map[string][]string{
		"*.go":                 {"top.go"},
		"*.{go,md}":            {"top.go", "top.md"},
		"**/*.go":              {"lib/d.go", "src/a.go", "src/test/b.go", "src/x/test/c.go", "top.go"},
		"**/test/*.go":         {"src/test/b.go", "src/x/test/c.go"},
		"src/**/*.{go,py}":     {"src/a.go", "src/a.py", "src/test/b.go", "src/x/test/c.go"},
		"src/**":               {"src/a.go", "src/a.py", "src/test/b.go", "src/x/test/c.go"},
		"src/**/x/**/c.go":     {"src/x/test/c.go"},
		"missing/**/*.go":      nil,
		"{lib,missing}/**":     {"lib/d.go"},
		"{src,src/test}/**.go": {"src/a.go", "src/test/b.go"},
		"{**,src/**}/a.go":     {"src/a.go"},
		"src/*/b.go":           {"src/test/b.go"},
	} {
		_, out, err := Handle(t.Context(), nil, GlobInput{Pattern: pattern, Path: root})
		if err != nil {
			t.Fatal(pattern, err)
		}
		got := slices.Clone(out.Files)
		for i := range got {
			got[i] = filepath.ToSlash(got[i])
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", pattern, got, want)
		}
	}
	for _, pattern := range []string{"[a-", filepath.Join(root, "*.go")} {
		if r, _, _ := Handle(t.Context(), nil, GlobInput{Pattern: pattern, Path: root}); !r.IsError {
			t.Errorf("%s: expected an error", pattern)
		}
	}
}
