package analyze

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestPEReadBatch(t *testing.T) {
	img := syntheticPE(0x8664, 0, 0, func(b []byte) {
		copy(b, []byte{255, 2, 0, 0, 0, 128, 63})
		binary.LittleEndian.PutUint64(b[16:], ^uint64(0))
	})
	binary.LittleEndian.PutUint32(img[0x98+240+8:], 0x500)
	path := rangeFixture(t, img)
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, AddressFormat: "rva", MaxResults: 2, Reads: []PERead{
		{RVA: "0", Types: "u16"}, {VA: "140001000", Types: "i8,u16,f32", Count: 2, Nonzero: true}, {RVA: "1010", Types: "u64"}, {RVA: "13ff", Types: "u32"},
	}})
	if p.Total != 4 || p.Next != 2 || !strings.Contains(string(p.Rows[0]), "[23117]") || !strings.Contains(string(p.Rows[1]), "[-1,2,1]") {
		t.Fatalf("%+v", p)
	}
	next := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, ResultID: p.ID, ResultOffset: p.Next})
	if !strings.Contains(string(next.Rows[0]), `["18446744073709551615"]`) || !strings.Contains(string(next.Rows[1]), "[0]") {
		t.Fatal(next)
	}
	reused := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, FromResult: p.ID, ResultIndex: 1, Reads: []PERead{{Types: "u8"}, {Types: "i64"}}})
	if !strings.Contains(string(reused.Rows[0]), "[255]") || !strings.Contains(string(reused.Rows[1]), `["-1"]`) {
		t.Fatal(reused)
	}
}

func TestPEReadLayout(t *testing.T) {
	img := syntheticPE(0x8664, 0, 0, func(b []byte) {
		for _, p := range []int{0, 16} {
			copy(b[p:], []byte{byte(p + 1), 0, 0xff, 0xff, 0x5c, 0xd5, 0, 0, 65, 0, 66, 0x12, 0x34})
		}
	})
	path := rangeFixture(t, img[:0x200+29])
	raw := int64(0x210)
	off := 4
	fields := []PEReadField{
		{Name: "item.id", Type: "u16"},
		{Name: "item.name", Type: "utf16le", Length: 4, Offset: &off},
		{Name: "code", Type: "utf8", Length: 3},
		{Name: "raw", Type: "bytes", Length: 2},
	}
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, Reads: []PERead{
		{RVA: "1000", Layout: "item", Fields: fields, Count: 2, Stride: 16}, {Offset: &raw, Layout: "item"},
	}})
	if p.Total != 3 {
		t.Fatal(p)
	}
	for i, row := range p.Rows {
		want := `"item":{"id":17,"name":"한"}`
		if i == 0 {
			want = `"item":{"id":1,"name":"한"}`
		}
		for _, value := range []string{want, `"code":"A"`, `"raw":"1234"`} {
			if !strings.Contains(string(row), value) {
				t.Fatalf("row %d: %s", i, row)
			}
		}
	}
	if !strings.Contains(string(p.Rows[1]), `"rva":"0x1010"`) || !strings.Contains(string(p.Rows[2]), `"offset":528`) || strings.Contains(string(p.Rows[2]), `"va"`) {
		t.Fatal(p)
	}
	for _, q := range []PERead{
		{Offset: &raw, Types: "u64", Count: 2},
		{RVA: "1010", Types: "u64", Count: 2},
		{Offset: &raw, RVA: "1000", Types: "u8"},
		{RVA: "0", Layout: "missing"},
		{RVA: "0", Types: "u32", Stride: 2},
		{RVA: "0", Types: "u8", Stride: maxPEReadSpan, Count: 2},
		{RVA: "0", Fields: []PEReadField{
			{Name: "a", Type: "utf16le", Length: 3}}},
		{RVA: "0", Fields: []PEReadField{{Name: "a", Type: "u8"},
			{Name: "a.b", Type: "u8"}}},
	} {
		if _, err := opPERead(AnalyzeInput{FilePath: path, Reads: []PERead{q}, MaxOutputChars: 1024}); err == nil {
			t.Errorf("accepted %+v", q)
		}
	}
}

func TestPEReadBounds(t *testing.T) {
	path := rangeFixture(t, syntheticPE(0x8664, 0, 0, func([]byte) {}))
	for _, q := range []PERead{{RVA: "13ff", Types: "u16"}, {RVA: "1000", Types: "u32", Count: 4097}, {RVA: "0", Types: "bad"}, {RVA: "0", VA: "0", Types: "u16"}, {RVA: "ffffffffffffffff", Types: "u8"}} {
		if _, err := opPERead(AnalyzeInput{FilePath: path, Reads: []PERead{q}, MaxOutputChars: 1024}); err == nil {
			t.Errorf("accepted %+v", q)
		}
	}
}
