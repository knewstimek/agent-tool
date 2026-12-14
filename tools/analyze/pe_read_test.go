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

func TestPEReadBounds(t *testing.T) {
	path := rangeFixture(t, syntheticPE(0x8664, 0, 0, func([]byte) {}))
	for _, q := range []PERead{{RVA: "13ff", Types: "u16"}, {RVA: "1000", Types: "u32", Count: 4097}, {RVA: "0", Types: "bad"}, {RVA: "0", VA: "0", Types: "u16"}, {RVA: "ffffffffffffffff", Types: "u8"}} {
		if _, err := opPERead(AnalyzeInput{FilePath: path, Reads: []PERead{q}, MaxOutputChars: 1024}); err == nil {
			t.Errorf("accepted %+v", q)
		}
	}
}
