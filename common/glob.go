package common

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

const maxBraceAlternatives = 1024

// ExpandBraces resolves {a,b} alternatives, which path.Match reads as literal
// text. Braces without a comma or a closing brace stay literal.
func ExpandBraces(pattern string) ([]string, error) {
	var out []string
	var expand func(string) error
	expand = func(p string) error {
		prefix, options, suffix := splitBraces(p)
		if options == nil {
			if len(out) == maxBraceAlternatives {
				return fmt.Errorf("glob %q expands to more than %d patterns", pattern, maxBraceAlternatives)
			}
			out = append(out, p)
			return nil
		}
		for _, option := range options {
			if err := expand(prefix + strings.TrimSpace(option) + suffix); err != nil {
				return err
			}
		}
		return nil
	}
	if err := expand(pattern); err != nil {
		return nil, err
	}
	return out, nil
}

func splitBraces(p string) (prefix string, options []string, suffix string) {
	for start := 0; start < len(p); start++ {
		if p[start] != '{' {
			continue
		}
		depth, from := 0, start+1
		var parts []string
		for i := start; i < len(p); i++ {
			switch p[i] {
			case '{':
				depth++
			case ',':
				if depth == 1 {
					parts = append(parts, p[from:i])
					from = i + 1
				}
			case '}':
				depth--
			}
			if depth == 0 {
				if parts != nil {
					return p[:start], append(parts, p[from:i]), p[i+1:]
				}
				break
			}
		}
	}
	return "", nil, ""
}

// MatchGlobSegments matches path segments, with ** spanning zero or more
// directories. On a mismatch only the latest ** needs to take one more segment.
func MatchGlobSegments(pattern, names []string) bool {
	p, n, star, taken := 0, 0, -1, 0
	for n < len(names) {
		if p < len(pattern) {
			if pattern[p] == "**" {
				star, taken = p, n
				p++
				continue
			}
			if ok, _ := path.Match(pattern[p], names[n]); ok {
				p++
				n++
				continue
			}
		}
		if star < 0 {
			return false
		}
		taken++
		p, n = star+1, taken
	}
	for p < len(pattern) && pattern[p] == "**" {
		p++
	}
	return p == len(pattern)
}

// FileGlob filters the files of a directory scan. Alternatives without a slash
// match the file name; those with one match the path relative to the scan root.
type FileGlob struct {
	names []string
	paths [][]string
}

// ParseFileGlob rejects invalid patterns, which would otherwise look like an
// empty result. An empty pattern matches every file.
func ParseFileGlob(pattern string) (FileGlob, error) {
	var g FileGlob
	if pattern == "" {
		return g, nil
	}
	alternatives, err := ExpandBraces(filepath.ToSlash(pattern))
	if err != nil {
		return g, err
	}
	for _, p := range alternatives {
		if _, err := path.Match(p, ""); err != nil {
			return FileGlob{}, fmt.Errorf("invalid glob %q: %w", pattern, err)
		}
		if strings.Contains(p, "/") {
			g.paths = append(g.paths, strings.Split(strings.TrimPrefix(path.Clean(p), "/"), "/"))
		} else {
			g.names = append(g.names, p)
		}
	}
	return g, nil
}

func (g FileGlob) Match(root, file string) bool {
	if g.names == nil && g.paths == nil {
		return true
	}
	base := filepath.Base(file)
	for _, p := range g.names {
		if ok, _ := path.Match(p, base); ok {
			return true
		}
	}
	if g.paths == nil {
		return false
	}
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return false
	}
	names := strings.Split(filepath.ToSlash(rel), "/")
	for _, p := range g.paths {
		if MatchGlobSegments(p, names) {
			return true
		}
	}
	return false
}
