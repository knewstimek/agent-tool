package analyze

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStringsFilterBeforeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "text.bin")
	data := []byte("skip\x00skip\x00prefix Error42!\x00skip\x00Error88")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	in := AnalyzeInput{FilePath: path, Pattern: "(?i)error[0-9]+", MaxResults: 1}
	out, err := opStrings(in)
	if err != nil || !strings.Contains(out, "0x00000a: prefix Error42!") || !strings.Contains(out, "truncated at max_results=1") || strings.Contains(out, "Error88") {
		t.Fatalf("%v %s", err, out)
	}
	in.Pattern = "^Error"
	out, err = opStrings(in)
	if err != nil || !strings.Contains(out, "Error88") || strings.Contains(out, "truncated") {
		t.Fatalf("%v %s", err, out)
	}
	in.Pattern = "["
	if _, err = opStrings(in); err == nil {
		t.Fatal("invalid regex accepted")
	}
}

func TestStringsUnicodePages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "text.bin")
	if err := os.WriteFile(path, []byte("skip\x00메시지-첫번째\x00메시지-두번째"), 0600); err != nil {
		t.Fatal(err)
	}
	in := AnalyzeInput{FilePath: path, Encoding: "utf8", Pattern: "메시지", MinLength: 7}
	whole, err := opStrings(in)
	if err != nil || !strings.Contains(whole, "2 strings found") || !strings.Contains(whole, "메시지-두번째") {
		t.Fatalf("%v %s", err, whole)
	}
	in.MaxOutputChars = 13
	var joined strings.Builder
	for i := 0; i < 10; i++ {
		out, err := opStrings(in)
		if err != nil || !utf8.ValidString(out) {
			t.Fatalf("%v %s", err, out)
		}
		body, cursor, more := strings.Cut(out, "\n... [continue with ")
		joined.WriteString(body)
		if !more {
			break
		}
		in.ResultOffset += in.MaxOutputChars
		if cursor != fmt.Sprintf("result_offset=%d]\n", in.ResultOffset) {
			t.Fatalf("invalid continuation %s", cursor)
		}
	}
	if joined.String() != whole {
		t.Fatalf("want %q, got %q", whole, joined.String())
	}
}
