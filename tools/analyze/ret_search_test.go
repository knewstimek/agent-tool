package analyze

import (
	"strings"
	"testing"
)

func retRows(t *testing.T, bin *cgBinary, f *retFilter) map[string]*retSeq {
	t.Helper()
	if f.depth == 0 {
		f.depth, f.maxBytes, f.family = defaultRetDepth, defaultRetDepth*5, -1
	}
	seqs, _ := scanRetSequences(bin, f)
	return seqs
}

func TestRetSearchFindsSequenceInsideAnotherInstruction(t *testing.T) {
	code := []byte{
		0xB8, 0x00, 0x41, 0x59, 0xC3, // mov eax,0xc3594100 -- bytes 59 C3 are pop rcx; ret
		0xC3,
	}
	bin := testSearchBinary(code, funcRange{begin: 0x1000, end: 0x1006})
	seqs := retRows(t, bin, &retFilter{})
	s := seqs["pop rcx ; ret"]
	if s == nil {
		var texts []string
		for k := range seqs {
			texts = append(texts, k)
		}
		t.Fatalf("pop rcx ; ret not found among %q", texts)
	}
	if s.rva != 0x1003 || s.effect != "rcx=stack[0x0]; sp+0x10; ret to stack[0x8]" {
		t.Fatalf("rva %#x effect %q", s.rva, s.effect)
	}
	if r := seqs["pop r9 ; ret"]; r == nil || r.rva != 0x1002 {
		t.Fatalf("REX-prefixed pop r9 ; ret at 0x1002 missing: %+v", r)
	}
}

func TestRetSearchEffectsAndFilters(t *testing.T) {
	code := []byte{
		0x48, 0x89, 0x41, 0x08, // mov [rcx+0x8],rax
		0x48, 0x94, // xchg rsp,rax
		0xC3,
		0x48, 0x8B, 0x41, 0x10, // mov rax,[rcx+0x10]
		0xFF, 0xE0, // jmp rax
	}
	bin := testSearchBinary(code)
	seqs := retRows(t, bin, &retFilter{})
	if s := seqs["mov qword ptr [rcx+0x8], rax ; xchg rsp, rax ; ret"]; s == nil ||
		s.effect != "rax=sp; [rcx+0x8]=rax; ret with sp=rax" {
		t.Fatalf("store + stack pointer replacement: %+v", s)
	}
	if s := seqs["mov rax, qword ptr [rcx+0x10] ; jmp rax"]; s == nil || s.effect != "rax=[rcx+0x10]; jmp to [rcx+0x10]" {
		t.Fatalf("jmp through a loaded register: %+v", s)
	}
	only := retRows(t, bin, &retFilter{kinds: map[string]bool{"jmp": true}})
	for text, s := range only {
		if s.kind != "jmp" {
			t.Fatalf("findings=jmp kept %q", text)
		}
	}
	rcx := retRows(t, bin, &retFilter{family: 1, depth: defaultRetDepth, maxBytes: defaultRetDepth * 5})
	if len(rcx) != 0 {
		t.Fatalf("no sequence here changes rcx, got %d", len(rcx))
	}
	q := retRows(t, bin, &retFilter{query: "sp=rax", family: -1, depth: defaultRetDepth, maxBytes: defaultRetDepth * 5})
	if len(q) == 0 || !strings.Contains(func() string {
		for k := range q {
			return k
		}
		return ""
	}(), "xchg") {
		t.Fatalf("query on the effect text: %v", q)
	}
}

func TestRetSearchStopsAtFarReturn(t *testing.T) {
	code := []byte{
		0x59,             // pop rcx
		0xCA, 0x0F, 0x28, // ret far 0x280f
		0xC3,
	}
	bin := testSearchBinary(code)
	for text := range retRows(t, bin, &retFilter{}) {
		if strings.Contains(text, "far") {
			t.Fatalf("a far return inside a sequence: %q", text)
		}
	}
}

func TestRetSearchX86RetN(t *testing.T) {
	code := []byte{
		0x58,             // pop eax
		0xC2, 0x08, 0x00, // ret 8
	}
	bin := testSearchBinary(code)
	bin.is64, bin.arch, bin.imageBase = false, "x86", 0x400000
	s := retRows(t, bin, &retFilter{})["pop eax ; ret 0x8"]
	if s == nil || s.effect != "eax=stack[0x0]; sp+0x10; ret to stack[0x4]" {
		t.Fatalf("x86 pop + ret 8: %+v", s)
	}
}
