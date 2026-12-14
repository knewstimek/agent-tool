package analyze

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPELinkedTables(t *testing.T) {
	path := rangeFixture(t, delayImportBytes())
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: path, PEOptions: []string{"delay", "iat"}, MaxResults: 1})
	if p.Total != 4 || p.Partial || !strings.Contains(string(p.Rows[0]), "DelayFn") {
		t.Fatal(p)
	}
	in := AnalyzeInput{Operation: "bin_diff", FilePath: path, FilePathB: rangeFixture(t, exportingDLL(0x8664, "Sample")), PEOptions: []string{"delay", "exports"}}
	diff := jsonAnalysis(t, in)
	if diff.Total != 5 || diff.Partial || !strings.Contains(string(diff.Rows[0]), "removed") || !strings.Contains(string(diff.Rows[4]), "added") {
		t.Fatal(diff)
	}
}
func TestPETables(t *testing.T) {
	for _, arch := range []string{"x86", "x64"} {
		path := filepath.Join("testdata", "pdb", "fixture_"+arch+".exe")
		s, err := collectPE(path, []string{"all"})
		if err != nil {
			t.Fatal(err)
		}
		if s.partial {
			for k, r := range s.rows {
				if r["error"] != nil {
					t.Errorf("%s %s %v", arch, k, r)
				}
			}
		}
		for _, key := range []string{"dos/e_lfanew", "coff/Machine", "optional/ImageBase", "sections/.text", "directories/certificates", "clr/image", "debug/0"} {
			if s.rows[key] == nil {
				t.Errorf("%s missing %s", arch, key)
			}
		}
		if s.rows["clr/image"]["managed"] != false {
			t.Fatal("native marked managed")
		}
		if len(s.order) < 90 {
			t.Fatal(len(s.order))
		}
		p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: path, PEOptions: []string{"directories"}, MaxResults: 3})
		if p.Total != 16 || p.Next != 3 {
			t.Fatal(p)
		}
	}
}
func TestPEDifference(t *testing.T) {
	a := syntheticPE(0x8664, 5, 12, func(b []byte) {
		binary.LittleEndian.PutUint32(b, 0x1000)
		binary.LittleEndian.PutUint32(b[4:], 12)
		binary.LittleEndian.PutUint16(b[8:], 0xa008)
	})
	path := rangeFixture(t, a)
	in := AnalyzeInput{Operation: "bin_diff", FilePath: path, FilePathB: path, PEOptions: []string{"all"}}
	if p := jsonAnalysis(t, in); p.Total != 0 || p.Partial {
		t.Fatal(p)
	}
	a[0x88] = 1
	in.FilePathB = rangeFixture(t, a)
	if p := jsonAnalysis(t, in); p.Total != 1 || !strings.Contains(string(p.Rows[0]), "TimeDateStamp") {
		t.Fatal(p)
	}
	in.Operation = "pe_info"
	in.FilePathB = ""
	in.PEOptions = []string{"relocations"}
	if p := jsonAnalysis(t, in); p.Total != 1 || !strings.Contains(string(p.Rows[0]), "4104") {
		t.Fatal(p)
	}
	a[0x204] = 99
	in.FilePath = rangeFixture(t, a)
	if p := jsonAnalysis(t, in); !p.Partial || !strings.Contains(string(p.Rows[0]), "error") {
		t.Fatal(p)
	}
}
func TestPESelectedTables(t *testing.T) {
	le := binary.LittleEndian
	for _, tc := range []struct {
		id    int
		name  string
		size  uint32
		check string
	}{
		{3, "exceptions", 12, "end_rva"}, {9, "tls", 40, "callbacks_va"}, {10, "load_config", 148, "guard_flags"}, {6, "debug", 28, "pdb"}, {2, "resources", 128, "sha256"},
	} {
		img := syntheticPE(0x8664, tc.id, tc.size, func(b []byte) {
			switch tc.id {
			case 10:
				le.PutUint32(b, 148)
			case 6:
				le.PutUint32(b[12:], 2)
				le.PutUint32(b[16:], 32)
				le.PutUint32(b[24:], 0x240)
				copy(b[64:], "RSDS")
				copy(b[88:], "a.pdb")
			case 2:
				for j := 0; j < 3; j++ {
					o := j * 24
					le.PutUint16(b[o+14:], 1)
					le.PutUint32(b[o+16:], uint32(j+1))
					le.PutUint32(b[o+20:], 0x80000000+uint32(o+24))
				}
				le.PutUint32(b[68:], 72)
				le.PutUint32(b[72:], 0x1060)
				le.PutUint32(b[76:], 4)
			}
		})
		p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: rangeFixture(t, img), PEOptions: []string{tc.name}})
		if p.Partial || p.Total != 1 || !strings.Contains(string(p.Rows[0]), tc.check) {
			t.Fatal(tc.name, p)
		}
	}
	img := syntheticPE(0x8664, 4, 16, func(b []byte) { le.PutUint32(b, 16); le.PutUint16(b[6:], 1) })
	le.PutUint32(img[0x98+112+32:], 0x200)
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: rangeFixture(t, img), PEOptions: []string{"certificates"}})
	if p.Partial || p.Total != 1 || !strings.Contains(string(p.Rows[0]), `"offset":512`) {
		t.Fatal(p)
	}
}
func TestPECertificateMetadata(t *testing.T) {
	// Synthetic SignedData envelope with no signatures or certificate chain.
	data := []byte{0x30, 0x16, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2, 0xa0, 9, 0x30, 7, 2, 1, 1, 0x31, 0, 0x30, 0}
	img := syntheticPE(0x8664, 4, 32, func(b []byte) {
		binary.LittleEndian.PutUint32(b, 32)
		binary.LittleEndian.PutUint16(b[6:], 2)
		copy(b[8:], data)
	})
	binary.LittleEndian.PutUint32(img[0x98+112+32:], 0x200)
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: rangeFixture(t, img), PEOptions: []string{"certificates"}})
	for _, field := range []string{"1.2.840.113549.1.7.2", "signed_data_version", "not performed"} {
		if p.Partial || p.Total != 1 || !strings.Contains(string(p.Rows[0]), field) {
			t.Fatal(field, p)
		}
	}
}
func TestPEInvalidRanges(t *testing.T) {
	img := syntheticPE(0x8664, 4, 32, func([]byte) {})
	binary.LittleEndian.PutUint32(img[0x98+240+20:], 0x100)
	p := jsonAnalysis(t, AnalyzeInput{Operation: "pe_info", FilePath: rangeFixture(t, img), PEOptions: []string{"validation"}})
	if !p.Partial || p.Total != 2 || !strings.Contains(string(p.Rows[0]), "certificate") || !strings.Contains(string(p.Rows[1]), "overlap") {
		t.Fatal(p)
	}
}
func TestPEManagedTables(t *testing.T) {
	path := filepath.Join(os.Getenv("WINDIR"), "Microsoft.NET", "Framework", "v4.0.30319", "System.Numerics.dll")
	if _, err := os.Stat(path); err != nil {
		t.Skip("optional .NET framework assembly")
	}
	s, err := collectPE(path, []string{"clr", "resources", "imports", "iat"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"clr/image", "clr/assembly/00000001", "clr/reference/00000001", "clr/type/00000002"} {
		if s.rows[key] == nil {
			t.Fatalf("missing %s %v", key, s.rows["validation/clr"])
		}
	}
	if s.rows["clr/assembly/00000001"]["name"] != "System.Numerics" {
		t.Fatal("wrong assembly")
	}
	for _, prefix := range []string{"imports/", "iat/", "resources/RT_VERSION/"} {
		found := false
		for k := range s.rows {
			if strings.HasPrefix(k, prefix) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing %s", prefix)
		}
	}
}
