package analyze

import (
	"debug/pe"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/arch/x86/x86asm"
)

// The import table names a function but not its arguments, so they are read
// from the DLL itself, found the way the loader would find it: x86 stdcall
// argument sizes (the export's ret N, which the value tracer needs to keep
// the stack pointer in step) and, for dataflow_search, the arguments an
// export reads. A DLL that cannot be found leaves them unknown.

// importPurge returns the bytes the imported function pops on return.
func importPurge(binPath string, ref importRef) int {
	return dllPurge(filepath.Dir(binPath), ref.dll, ref.name, ref.ordinal, 0)
}

var purgeCache sync.Map // "dir|dll|name|ordinal" -> int

func dllPurge(dir, dll, name string, ordinal uint32, depth int) int {
	key := strings.ToLower(dir+"|"+dll+"|"+name) + "|" + strconv.Itoa(int(ordinal))
	if v, ok := purgeCache.Load(key); ok {
		return v.(int)
	}
	n := 0
	if img, rva, ok := resolveExport(dir, dll, name, ordinal, 0x14c, depth); ok {
		n = img.purgeAt(dir, rva, depth)
	}
	purgeCache.Store(key, n)
	return n
}

var importArgUseCache sync.Map // "dir|dll|name|ordinal|machine" -> argUse

// importArgUse is the argument use of an imported function, read from the
// DLL beside binPath or in the system directory.
func importArgUse(binPath string, ref importRef, is64 bool, depth int) argUse {
	machine := uint16(0x14c)
	if is64 {
		machine = 0x8664
	}
	dir := filepath.Dir(binPath)
	key := strings.ToLower(dir+"|"+ref.dll+"|"+ref.name) + "|" + strconv.Itoa(int(ref.ordinal)) + "|" + strconv.Itoa(int(machine))
	if v, ok := importArgUseCache.Load(key); ok {
		return v.(argUse)
	}
	var u argUse
	if img, rva, ok := resolveExport(dir, ref.dll, ref.name, ref.ordinal, machine, depth); ok {
		u = computeArgUse(img.binary(), rva, depth+1)
	}
	importArgUseCache.Store(key, u)
	return u
}

// resolveExport finds the code of dll's export name (or ordinal when name is
// empty), following forwarders (kernel32 -> kernelbase). The first candidate
// DLL exporting it decides.
func resolveExport(dir, dll, name string, ordinal uint32, machine uint16, depth int) (*dllImage, uint32, bool) {
	if depth > 4 || dll == "" {
		return nil, 0, false
	}
	for _, img := range dllCandidates(dir, dll, machine) {
		e, ok := img.exports[name]
		if name == "" || !ok {
			if e, ok = img.byOrdinal[ordinal]; !ok || name != "" {
				continue
			}
		}
		if !e.forwarder {
			return img, e.rva, true
		}
		// "KERNELBASE.CreateFileA" or "NTDLL.#123"
		fw := img.forwards[e.rva]
		i := strings.LastIndexByte(fw, '.')
		if i <= 0 {
			return nil, 0, false
		}
		target, fn := fw[:i], fw[i+1:]
		if strings.HasPrefix(fn, "#") {
			ord, _ := strconv.Atoi(fn[1:])
			return resolveExport(dir, target, "", uint32(ord), machine, depth+1)
		}
		return resolveExport(dir, target, fn, 0, machine, depth+1)
	}
	return nil, 0, false
}

// dllImage is a DLL's code and export/import tables, read once.
type dllImage struct {
	path      string
	is64      bool
	imageBase uint64
	exports   map[string]exportEntry // by name
	byOrdinal map[uint32]exportEntry
	forwards  map[uint32]string // forwarder export RVA -> "DLL.Func"
	imports   map[uint64]importRef
	exec      []cgSection
	funcs     []funcRange // x64: .pdata
	binOnce   sync.Once
	bin       *cgBinary
}

var dllImages sync.Map // "path|machine" -> *dllImage (nil when unusable)

// dllCandidates lists the DLLs of the machine type that may hold dll's
// exports, the way the loader would see them from the analyzed binary:
// beside the binary, then the system directory. An API set name
// (api-ms-win-*) maps to the DLL implementing most of the set (kernelbase,
// ucrtbase for the CRT); its downlevel stub comes last, since those stubs
// forward back to the pre-Windows 8 DLLs (kernel32), which forward to the set
// again.
func dllCandidates(dir, dll string, machine uint16) []*dllImage {
	lower := strings.ToLower(dll)
	candidates := dllSearchPaths(dir, dll, machine)
	if sys := systemDLLDir(machine); sys != "" {
		if strings.HasPrefix(lower, "api-ms-win-") || strings.HasPrefix(lower, "ext-ms-win-") {
			if filepath.Ext(lower) == "" {
				lower += ".dll"
			}
			impl := "kernelbase.dll"
			if strings.HasPrefix(lower, "api-ms-win-crt-") {
				impl = "ucrtbase.dll"
			}
			candidates = append(candidates, filepath.Join(sys, impl), filepath.Join(sys, "downlevel", lower))
		}
	}
	var out []*dllImage
	for _, c := range candidates {
		key := c + "|" + strconv.Itoa(int(machine))
		v, ok := dllImages.Load(key)
		if !ok {
			v = readDLL(c, machine)
			dllImages.Store(key, v)
		}
		if img := v.(*dllImage); img != nil {
			out = append(out, img)
		}
	}
	return out
}

func readDLL(path string, machine uint16) *dllImage {
	f, err := pe.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if f.FileHeader.Machine != machine {
		return nil // the same name for another machine type: not this image's
	}
	img := &dllImage{path: path, is64: machine == 0x8664, imageBase: peImageBase(f), exports: map[string]exportEntry{},
		byOrdinal: map[uint32]exportEntry{}, forwards: map[uint32]string{}}
	for _, e := range parseExports(f) {
		if e.name != "" {
			img.exports[e.name] = e
		}
		img.byOrdinal[e.ordinal] = e
		if e.forwarder {
			img.forwards[e.rva] = readPEString(f, e.rva)
		}
	}
	// No path: only the names of this DLL's own imports are followed, and
	// naming its ordinal imports would open further DLLs for nothing.
	img.imports = peImports(f, img.imageBase, "")
	for _, s := range f.Sections {
		if s.Characteristics&0x20000000 != 0 {
			if d, err := s.Data(); err == nil {
				img.exec = append(img.exec, cgSection{rva: s.VirtualAddress, data: d})
			}
		}
	}
	if img.is64 {
		if pd := loadPdata(f, img.imageBase); pd != nil {
			img.funcs = pdataFuncTable(pd)
		}
	}
	return img
}

// binary is the DLL as a cgBinary for the value tracer: its code, .pdata
// functions and imports.
func (img *dllImage) binary() *cgBinary {
	img.binOnce.Do(func() {
		arch := "x86"
		if img.is64 {
			arch = "x64"
		}
		img.bin = &cgBinary{imageBase: img.imageBase, is64: img.is64, arch: arch, format: "PE",
			symbols: map[uint64]string{}, execSections: img.exec, funcTable: img.funcs,
			path: img.path, imports: img.imports}
	})
	return img.bin
}

// purgeAt walks the code at rva to its ret N.
func (img *dllImage) purgeAt(dir string, rva uint32, depth int) int {
	sec := sectionContainingRVA(img.exec, rva)
	if sec == nil {
		return 0
	}
	seen := map[int]bool{}
	stack := []int{int(rva - sec.rva)}
	for len(stack) > 0 && len(seen) < 4000 {
		pos := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if pos < 0 || pos >= len(sec.data) || seen[pos] {
			continue
		}
		seen[pos] = true
		in, err := x86asm.Decode(sec.data[pos:], 32)
		if err != nil || in.Len == 0 || sec.data[pos] == 0xCC {
			continue
		}
		if in.Op == x86asm.RET {
			if imm, ok := in.Args[0].(x86asm.Imm); ok {
				return int(imm)
			}
			return 0
		}
		// An export that is a jmp through its own import table (a thunk
		// into another DLL) takes that function's size.
		if in.Op == x86asm.JMP {
			if m, ok := in.Args[0].(x86asm.Mem); ok && m.Base == 0 && m.Index == 0 {
				if ref, ok := img.imports[uint64(uint32(m.Disp))]; ok {
					return dllPurge(dir, ref.dll, ref.name, ref.ordinal, depth+1)
				}
			}
		}
		stack = append(stack, flowSuccessors(sec.data, in, pos)...)
	}
	return 0
}

// functionRangeAt is the function starting at target: its table entry, or,
// for a start the table lacks (an x64 leaf without unwind data), the code up
// to the next known start. ok is false when target is inside another function.
func functionRangeAt(bin *cgBinary, target uint32) (funcRange, bool) {
	if fn := findFunc(bin.funcTable, target); fn != nil {
		return *fn, fn.begin == target && fn.owner == 0
	}
	sec := sectionContainingRVA(bin.execSections, target)
	if sec == nil {
		return funcRange{}, false
	}
	end := sec.rva + uint32(len(sec.data))
	if i := sort.Search(len(bin.funcTable), func(i int) bool { return bin.funcTable[i].begin > target }); i < len(bin.funcTable) {
		end = min(end, bin.funcTable[i].begin)
	}
	return funcRange{begin: target, end: end}, true
}
