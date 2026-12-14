package analyze

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestScopedSearch(t *testing.T) {
	img := syntheticPE(0x8664, 0, 0, func(b []byte) {
		copy(b, []byte{255, 0, 129, 255, 0, 129})
		copy(b[8:], encodeUTF16LE("가😀나"))
		b[len(b)-1] = 9
	})
	binary.LittleEndian.PutUint32(img[0x98+240+8:], 0x500)
	file := rangeFixture(t, img)
	in := AnalyzeInput{Operation: "pattern_search", FilePath: file, Pattern: `\xff(\x00.)`, Section: ".rdata", MaxResults: 1, SearchOptions: &SearchOptions{Regex: true}}
	p := jsonAnalysis(t, in)
	if p.Total != 2 || !strings.Contains(string(p.Rows[0]), `"offset":512`) || !strings.Contains(string(p.Rows[0]), `"bytes":"0081"`) {
		t.Fatal(p)
	}
	next := jsonAnalysis(t, AnalyzeInput{Operation: "pattern_search", FilePath: file, ResultID: p.ID, ResultOffset: p.Next})
	if !strings.Contains(string(next.Rows[0]), `"offset":515`) {
		t.Fatal(next)
	}
	in.Pattern = "09 ??"
	in.SearchOptions = &SearchOptions{Mapped: true}
	tail := jsonAnalysis(t, in)
	if tail.Total != 1 || !strings.Contains(string(tail.Rows[0]), `"rva":"0x13ff"`) {
		t.Fatal(tail)
	}
	s := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: file, Encoding: "utf16le", MinLength: 3, Pattern: "가", SearchOptions: &SearchOptions{RVA: "1008", Length: 10}})
	if s.Total != 1 || !strings.Contains(string(s.Rows[0]), `"chars":3`) || !strings.Contains(string(s.Rows[0]), `"byte_length":8`) {
		t.Fatal(s)
	}
}
