package analyze

import (
	"context"
	"debug/pe"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rangeFixture(t testing.TB, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func BenchmarkDisassembleRanges(b *testing.B) {
	data := make([]byte, 3*512)
	for i := range data {
		data[i] = 0xcc
		if i%32 == 0 {
			data[i] = 0x90
		}
	}
	path := rangeFixture(b, data)
	for _, name := range []string{"separate", "batch", "filtered"} {
		b.Run(name, func(b *testing.B) {
			var inputs []AnalyzeInput
			var ranges []DisasmRange
			for i := range 3 {
				off := int64(i * 512)
				if name == "separate" {
					inputs = append(inputs, AnalyzeInput{FilePath: path, Offset: int(off), Count: 512})
					continue
				}
				r := DisasmRange{Offset: &off, Length: 512}
				if name == "filtered" {
					r.Exclude = "^int3$"
				}
				ranges = append(ranges, r)
			}
			if len(ranges) > 0 {
				inputs = []AnalyzeInput{{FilePath: path, Count: 512, Ranges: ranges}}
			}
			var size int
			for b.Loop() {
				size = 0
				for _, in := range inputs {
					out, err := opDisassemble(in)
					if err != nil {
						b.Fatal(err)
					}
					size += len(out)
				}
			}
			b.ReportMetric(float64(size), "output-B/op")
		})
	}
}

func TestDisassembleRanges(t *testing.T) {
	img := syntheticPE(pe.IMAGE_FILE_MACHINE_AMD64, 0, 0, func(sec []byte) {
		copy(sec, []byte{0x90, 0xcc, 0x50, 0x51, 0xc3, 0x90})
	})
	offset := int64(0x200)
	in := AnalyzeInput{Operation: "disassemble", FilePath: rangeFixture(t, img), Ranges: []DisasmRange{
		{RVA: "1000", Length: 5, Include: "^PUSH", Exclude: "int3", Before: 2},
		{VA: fmt.Sprintf("%#x", synthImageBase+synthSecRVA+4), Length: 1},
		{Offset: &offset, Length: 2, Exclude: "^nop"},
	}}
	res, out, err := Handle(t.Context(), nil, in)
	if err != nil || res.IsError {
		t.Fatalf("%v %v", res, err)
	}
	want := []string{"0x1000:  nop", "0x1002:  push rax", "0x1003:  push rcx", "0x140001004:  ret", "0x201:  int3"}
	for _, s := range want {
		if strings.Count(out.Result, s) != 1 {
			t.Errorf("want one %q in %s", s, out.Result)
		}
	}
	if strings.Count(out.Result, ":  ") != len(want) {
		t.Error(out.Result)
	}
	in.MaxOutputChars = 24
	page, err := opDisassemble(in)
	if err != nil || !strings.Contains(page, "result_offset=24") {
		t.Fatalf("%v %s", err, page)
	}
	in.ResultOffset = 24
	page, err = opDisassemble(in)
	if err != nil || !strings.HasPrefix(page, out.Result[24:48]) {
		t.Fatalf("%v %s", err, page)
	}
}

func TestDisassembleRangesRVANotes(t *testing.T) {
	path := rangeFixture(t, syntheticPE(pe.IMAGE_FILE_MACHINE_AMD64, 0, 0, func(sec []byte) { sec[0] = 0x90 }))
	db := filepath.Join(t.TempDir(), "notes.sqlite")
	annotationCall(t, AnalyzeInput{FilePath: path, AnnotationsPath: db, Operation: "annotation_set", VA: "0x140001000", Comment: "entry note"})
	out, err := opDisassemble(AnalyzeInput{FilePath: path, AnnotationsPath: db, Ranges: []DisasmRange{
		{RVA: "1000", Length: 1}, {VA: "140001000", Length: 1},
	}})
	if err != nil || strings.Count(out, "entry note") != 2 {
		t.Fatalf("%v %s", err, out)
	}
}

func TestDisassembleRangesLimits(t *testing.T) {
	data := make([]byte, 4096)
	for i := range data {
		data[i] = 0x90
	}
	copy(data[4000:], []byte{0x50, 0x51, 0x52})
	off := int64(0)
	in := AnalyzeInput{FilePath: rangeFixture(t, data), Count: 2, Ranges: []DisasmRange{
		{Offset: &off, Length: len(data), Include: "^push"},
		{Offset: &off, Length: 4, Include: "^ret"},
	}}
	out, err := opDisassemble(in)
	if err != nil || strings.Count(out, ":  push") != 2 || !strings.Contains(out, "next offset 4002, 94 bytes left") || !strings.Contains(out, "0 rows") {
		t.Fatalf("%v %s", err, out)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := opDisassembleContext(ctx, in); err != context.Canceled {
		t.Fatal(err)
	}
}

func TestDisassembleRangesErrors(t *testing.T) {
	path := rangeFixture(t, syntheticPE(pe.IMAGE_FILE_MACHINE_AMD64, 0, 0, func([]byte) {}))
	zero := int64(0)
	for _, r := range []DisasmRange{
		{Length: 1}, {Offset: &zero, VA: "1000", Length: 1}, {Offset: &zero, Length: 0},
		{Offset: &zero, Length: 1<<20 + 1}, {Offset: &zero, Length: 1, Include: "["},
		{Offset: &zero, Length: 1, Before: 9}, {Offset: &zero, Length: 2048},
		{RVA: "13ff", Length: 2}, {VA: "1000", Length: 1},
	} {
		if _, err := opDisassemble(AnalyzeInput{FilePath: path, Ranges: []DisasmRange{r}}); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}
