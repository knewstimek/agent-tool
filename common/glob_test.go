package common

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestExpandBraces(t *testing.T) {
	for pattern, want := range map[string][]string{
		"*.go":           {"*.go"},
		"*.{go,md}":      {"*.go", "*.md"},
		"{a,{b,c}}.x":    {"a.x", "b.x", "c.x"},
		"{a,b}/{c,d}":    {"a/c", "a/d", "b/c", "b/d"},
		"{single}.x":     {"{single}.x"},
		"{single}.{a,b}": {"{single}.a", "{single}.b"},
		"{a,b":           {"{a,b"},
		"a{,.bak}":       {"a", "a.bak"},
	} {
		got, err := ExpandBraces(pattern)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: got %q %v, want %q", pattern, got, err, want)
		}
	}
	if _, err := ExpandBraces(strings.Repeat("{a,b}", 40)); err == nil {
		t.Error("unbounded expansion accepted")
	}
}

func TestFileGlob(t *testing.T) {
	root := filepath.FromSlash("/repo")
	for _, tc := range []struct {
		glob, file string
		want       bool
	}{
		{"", "a/b.go", true},
		{"*.go", "a/b.go", true},
		{"*.{go,md}", "a/b.md", true},
		{"*.{go,md}", "a/b.py", false},
		{"a/*.go", "a/b.go", true},
		{"a/*.go", "a/x/b.go", false},
		{"**/x/*.go", "a/x/b.go", true},
		{"**/x/*.go", "x/b.go", true},
		{"a/**", "a/x/y/b.go", true},
		{"a/**/y/**/b.go", "a/x/y/z/w/b.go", true},
		{"a/**/y/*.go", "a/y/x/y/b.go", true},
		{"a/**/y/*.go", "a/y/x/b.go", false},
		{"./a/*.go", "a/b.go", true},
		{"{a,c}/**/*.go", "c/x/b.go", true},
	} {
		g, err := ParseFileGlob(tc.glob)
		if err != nil {
			t.Fatal(tc.glob, err)
		}
		if got := g.Match(root, filepath.Join(root, filepath.FromSlash(tc.file))); got != tc.want {
			t.Errorf("%q on %s = %v", tc.glob, tc.file, got)
		}
	}
	if _, err := ParseFileGlob("[a-"); err == nil {
		t.Error("invalid glob accepted")
	}
}
