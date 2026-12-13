package analyze

import (
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

const (
	defaultXrefMaxResults = 200
	maxXrefMaxResults     = 1000
)

// xrefSection holds a code section's data and base address for xref scanning.
type xrefSection struct {
	data []byte
	// For x86/x64: offset from imageBase (RVA).
	// For ARM: offset from imageBase (RVA) or absolute VA depending on format.
	rva uint32
}

// xrefBinary holds the info needed to scan for cross-references in any binary format.
type xrefBinary struct {
	imageBase uint64
	arch      string // "x86", "x64", "arm64", "arm32"
	sections  []xrefSection
	format    string // "PE", "ELF", "Mach-O"

	dataSections []xrefDataSection
	relocSlots   []uint32          // PE: sorted RVAs of relocated pointer slots
	hasRelocs    bool              // PE: relocSlots is authoritative
	relative     map[uint32]uint32 // ELF PIE: slot RVA -> target RVA
}

// xrefResult holds a single cross-reference result with type classification.
type xrefResult struct {
	refType string // CALL, JMP, LEA, MOV, PUSH, Jcc, BL, B, ADRP
	line    string // formatted output line
}

// xrefTargetRange is an exact target when startVA == endVA, otherwise an
// inclusive address range. Keeping the normalized VA and RVA forms avoids
// reparsing and makes every architecture apply identical range semantics.
type xrefTargetRange struct {
	imageBase        uint64
	startVA, endVA   uint64
	startRVA, endRVA uint32
}

func (r xrefTargetRange) containsRVA(candidate int64) (uint64, bool) {
	if candidate < 0 || uint64(candidate) > 0xFFFFFFFF {
		return 0, false
	}
	rva := uint32(candidate)
	if rva < r.startRVA || rva > r.endRVA {
		return 0, false
	}
	return r.imageBase + uint64(rva), true
}

func (r xrefTargetRange) containsVA(candidate uint64) bool {
	return candidate >= r.startVA && candidate <= r.endVA
}

func (r xrefTargetRange) isRange() bool {
	return r.startVA != r.endVA
}

func (r xrefTargetRange) label() string {
	if r.isRange() {
		return fmt.Sprintf("range 0x%x-0x%x", r.startVA, r.endVA)
	}
	return fmt.Sprintf("0x%x", r.startVA)
}

// opXref finds the code and data that reference a target virtual address, an
// inclusive address range (target_end_va), every string containing a text
// (target_text), or a structure field (field, see opXrefField). Supports PE,
// ELF, and Mach-O binaries with x86, x64, ARM64, and ARM32 architectures.
//
// Performance: full-scans all executable and data sections on every call (no
// caching). Direct branches use cheap byte-pattern matching. A ModRM prefilter
// limits x86asm decoding to possible x64 RIP-relative memory forms, and the
// immediate scan decodes only where a 4/8-byte value falls in the target
// range. Unlike call_graph, which collects ALL call targets (high
// false-positive risk from data bytes), exact xref matches against a specific
// target address, so false positives remain statistically unlikely. Range-match
// probability grows with the requested span, so callers should keep ranges
// task-sized.
func opXref(ctx context.Context, input AnalyzeInput) (string, error) {
	if input.Field != "" {
		return opXrefField(ctx, input)
	}
	if input.TargetText != "" && input.TargetVA != "" {
		return "", fmt.Errorf("pass either target_va or target_text, not both")
	}
	if input.TargetVA == "" && input.TargetText == "" {
		return "", fmt.Errorf("xref needs target_va (address or range start), target_text (find the strings containing it, then their references) or field (Class::member)")
	}

	var targetVA, targetEndVA uint64
	if input.TargetVA != "" {
		var err error
		if targetVA, err = parseHexAddr(input.TargetVA); err != nil {
			return "", fmt.Errorf("invalid target_va: %s", input.TargetVA)
		}
		targetEndVA = targetVA
		if input.TargetEndVA != "" {
			if targetEndVA, err = parseHexAddr(input.TargetEndVA); err != nil {
				return "", fmt.Errorf("invalid target_end_va: %s", input.TargetEndVA)
			}
			if targetEndVA < targetVA {
				return "", fmt.Errorf("target_end_va 0x%x must be greater than or equal to target_va 0x%x", targetEndVA, targetVA)
			}
		}
	}

	bin, err := xrefOpen(input.FilePath)
	if err != nil {
		return "", err
	}
	maxRes := input.MaxResults
	if maxRes <= 0 {
		maxRes = defaultXrefMaxResults
	}
	if maxRes > maxXrefMaxResults {
		maxRes = maxXrefMaxResults
	}
	loc := newXrefLocator(input.FilePath, input.PDBPath, input.PDBForce)

	if input.TargetText != "" {
		return xrefText(bin, loc, input.TargetText, maxRes, input.view), nil
	}

	if targetVA < bin.imageBase {
		return "", fmt.Errorf("target_va 0x%x is below image base 0x%x", targetVA, bin.imageBase)
	}
	if targetVA-bin.imageBase > 0xFFFFFFFF {
		return "", fmt.Errorf("target_va 0x%x is too far from image base 0x%x (offset exceeds 4GB)", targetVA, bin.imageBase)
	}
	if targetEndVA-bin.imageBase > 0xFFFFFFFF {
		return "", fmt.Errorf("target_end_va 0x%x is too far from image base 0x%x (offset exceeds 4GB)", targetEndVA, bin.imageBase)
	}
	target := bin.target(targetVA, targetEndVA)

	refs, found := scanXrefs(bin, target, maxRes)
	var sb strings.Builder
	if input.view != nil && found > 0 {
		input.view.references(refs, loc, targetVA, maxRes)
		return "", nil
	}
	writeXrefs(&sb, bin, loc, target.label(), refs, found, maxRes)
	if found == 0 && !target.isRange() {
		// Agent-first guidance: 0 direct refs to a mid-function address usually
		// means the caller wanted the enclosing function. Point at its start.
		if hint := xrefEnclosingHint(input.FilePath, targetVA); hint != "" {
			sb.WriteString(hint)
		}
	}
	return sb.String(), nil
}

// xrefOpen tries PE, then ELF, then Mach-O.
func xrefOpen(path string) (*xrefBinary, error) {
	bin, err := xrefOpenPE(path)
	if err != nil {
		bin, err = xrefOpenELF(path)
	}
	if err != nil {
		bin, err = xrefOpenMachO(path)
	}
	if err != nil {
		return nil, fmt.Errorf("xref: not a valid PE, ELF, or Mach-O file: %w", err)
	}
	return bin, nil
}

func (b *xrefBinary) target(startVA, endVA uint64) xrefTargetRange {
	return xrefTargetRange{imageBase: b.imageBase, startVA: startVA, endVA: endVA,
		startRVA: uint32(startVA - b.imageBase), endRVA: uint32(endVA - b.imageBase)}
}

// scanXrefs collects code references (branches, RIP-relative operands,
// immediates and absolute addresses) and stored data pointers.
func scanXrefs(bin *xrefBinary, target xrefTargetRange, maxRes int) ([]xrefResult, int) {
	var refs []xrefResult
	found := 0
	for _, sec := range bin.sections {
		if found >= maxRes {
			break
		}
		switch bin.arch {
		case "x64":
			refs, found = collectXref64(sec.data, sec.rva, target, maxRes, found, refs)
		case "x86":
			refs, found = collectXref32(sec.data, sec.rva, target, maxRes, found, refs)
		case "arm64":
			refs, found = collectXrefARM64(sec.data, sec.rva, target, maxRes, found, refs)
		case "arm32":
			refs, found = collectXrefARM32(sec.data, sec.rva, target, maxRes, found, refs)
		}
	}
	if mode := map[string]int{"x86": 32, "x64": 64}[bin.arch]; mode != 0 {
		reported := make(map[uint64]bool, len(refs))
		for _, r := range refs {
			reported[r.lineVA()] = true
		}
		for _, sec := range bin.sections {
			if found >= maxRes {
				break
			}
			refs, found = collectXrefImm(sec.data, sec.rva, target, mode, reported, maxRes, found, refs)
		}
		if found < maxRes {
			refs, found = collectXrefImageBase(bin, target, reported, maxRes, found, refs)
		}
		if found < maxRes {
			refs, found = collectXrefSwitchCases(bin, target, reported, maxRes, found, refs)
		}
	}
	if found < maxRes {
		refs, found = collectXrefData(bin, target, maxRes, found, refs)
	}
	return refs, found
}

// writeXrefs prints the summary line, the located references and the count.
func writeXrefs(sb *strings.Builder, bin *xrefBinary, loc *xrefLocator, label string, refs []xrefResult, found, maxRes int) {
	archLabel := bin.arch
	if bin.format != "" {
		archLabel = bin.format + "/" + bin.arch
	}
	nfuncs := annotateXrefs(bin, loc, refs)
	if found > 0 {
		counts := make(map[string]int)
		for _, r := range refs {
			counts[r.refType]++
		}
		fmt.Fprintf(sb, "%d references to %s (%s):", found, label, archLabel)
		var parts []string
		for _, typ := range []string{"CALL", "JMP", "LEA", "MOV", "DATA", "PUSH", "PTR", "Jcc", "BL", "B", "ADRP"} {
			if c, ok := counts[typ]; ok {
				parts = append(parts, fmt.Sprintf(" %d %s", c, typ))
			}
		}
		sb.WriteString(strings.Join(parts, ","))
		if nfuncs > 0 {
			fmt.Fprintf(sb, "; code in %d function(s)", nfuncs)
		}
		sb.WriteString("\n\n")
	} else {
		fmt.Fprintf(sb, "Cross-references to %s (%s):\n\n", label, archLabel)
	}
	for _, r := range refs {
		sb.WriteString(r.line)
	}
	if found == 0 {
		sb.WriteString("No references found.\n")
	}
	fmt.Fprintf(sb, "\n(%d references found)", found)
	if found >= maxRes {
		fmt.Fprintf(sb, " -- truncated at max_results=%d", maxRes)
	}
	sb.WriteString("\n")
}

// xrefText finds the stored strings containing text and the references to
// each, so "who prints 'Login failed'" is one call.
func xrefText(bin *xrefBinary, loc *xrefLocator, text string, maxRes int, v *analysisView) string {
	strs := findXrefStrings(bin, text)
	var sb strings.Builder
	if len(strs) == 0 {
		fmt.Fprintf(&sb, "No string containing %q in the data sections (searched UTF-8/ASCII and UTF-16LE). Try a shorter or differently cased fragment, or the strings operation to list what is there.\n", text)
		return sb.String()
	}
	fmt.Fprintf(&sb, "%d string(s) containing %q", len(strs), text)
	if len(strs) == maxXrefTextStrings {
		sb.WriteString(" (first ones only; use a more specific text)")
	}
	sb.WriteString("\n")
	left := maxRes
	for _, s := range strs {
		enc := "ascii"
		if s.wide {
			enc = "utf-16"
		}
		fmt.Fprintf(&sb, "\n== %q at 0x%x (%s, %s)\n", s.text, s.va, s.section, enc)
		if v != nil {
			row := resultRow{"kind": "string", "encoding": enc, "section": s.section}
			v.address(row, "", s.va)
			v.addText(row, "value", s.text)
			if left <= 0 {
				v.partial = true
			}
		}
		if left <= 0 {
			sb.WriteString("(skipped: max_results reached)\n")
			continue
		}
		// Share max_results across the strings so one busy format string
		// does not hide the rest.
		budget := min(left, max(maxRes/len(strs), 5))
		refs, found := scanXrefs(bin, bin.target(s.va, s.va), budget)
		if v != nil {
			v.references(refs, loc, s.va, budget)
		} else {
			writeXrefs(&sb, bin, loc, fmt.Sprintf("0x%x", s.va), refs, found, budget)
		}
		left -= found
	}
	return sb.String()
}

// xrefEnclosingHint returns an actionable note when a target with no direct
// references sits inside (or is the start of) a known function. PE-only -- it
// reuses the export + call-graph discovery resolver. Returns "" when nothing
// useful can be said (non-PE, target not in code, or no enclosing function found).
func xrefEnclosingHint(filePath string, targetVA uint64) string {
	f, err := pe.Open(filePath)
	if err != nil {
		return ""
	}
	defer f.Close()

	imageBase := peImageBase(f)
	if targetVA < imageBase || targetVA-imageBase > 0xFFFFFFFF {
		return ""
	}
	if m := f.FileHeader.Machine; m != 0x14c && m != 0x8664 {
		return "" // x86asm-based resolution would emit garbage on ARM
	}
	queryRVA := uint32(targetVA - imageBase)
	mode := 32
	if f.FileHeader.Machine != 0x14c {
		mode = 64
	}
	// Full resolution (export + call-graph discovery, then heuristic) so we can
	// distinguish a real-but-indirect target, a mid-function address, and an
	// address that is not even an instruction boundary.
	bounds := heuristicFuncBoundsFromPE(f, imageBase, queryRVA)
	refined := refineFuncStart(f, queryRVA, bounds, mode)
	if refined == nil {
		return ""
	}
	startVA := imageBase + uint64(refined.StartRVA)
	name := refined.startSourceLabel()
	// Only assert an enclosing function when resolution is confident (export or a
	// discovered call target). A heuristic/low guess may be mid-instruction or a
	// wrong boundary -- claiming it would just repeat the original mislabeling.
	confident := refined.Confidence == "exact" || refined.Confidence == "high"

	switch {
	case confident && startVA == targetVA:
		return fmt.Sprintf("\nNote: 0x%x is a function start (%s) with no DIRECT callers -- "+
			"it may be reached indirectly (vtable / callback / computed call), which xref cannot see.\n",
			targetVA, name)
	case confident:
		return fmt.Sprintf("\nNote: 0x%x is inside function 0x%x (%s), not its start. "+
			"To find that function's callers, run xref with target_va=\"0x%x\".\n",
			targetVA, startVA, name, startVA)
	default:
		return fmt.Sprintf("\nNote: 0x%x could not be confidently mapped to a function (no export "+
			"or call-graph match). It may fall inside an instruction or in an indirectly-reached "+
			"function -- run function_at on it, or disassemble around a nearby function start.\n", targetVA)
	}
}

// --- Binary format openers ---

func xrefOpenPE(path string) (*xrefBinary, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	imageBase := peImageBase(f)
	arch := "x86"
	switch f.FileHeader.Machine {
	case 0x8664:
		arch = "x64"
	case 0xaa64:
		arch = "arm64"
	case 0x01c0, 0x01c2, 0x01c4: // ARM, ARMv7 Thumb, ARMv7
		arch = "arm32"
	}

	var sections []xrefSection
	var dataSections []xrefDataSection
	for _, sec := range f.Sections {
		data, err := sec.Data()
		if err != nil || len(data) == 0 {
			continue
		}
		if sec.Characteristics&0x20000000 == 0 { // IMAGE_SCN_MEM_EXECUTE
			// Relocation and resource data hold no program pointers.
			if sec.Name != ".reloc" && sec.Name != ".rsrc" && sec.Characteristics&0x40000000 != 0 {
				dataSections = append(dataSections, xrefDataSection{name: sec.Name, rva: sec.VirtualAddress, data: data})
			}
			continue
		}
		sections = append(sections, xrefSection{data: data, rva: sec.VirtualAddress})
	}
	relocs := peRelocSlots(f)

	return &xrefBinary{imageBase: imageBase, arch: arch, sections: sections, format: "PE",
		dataSections: dataSections, relocSlots: relocs, hasRelocs: len(relocs) > 0}, nil
}

func xrefOpenELF(path string) (*xrefBinary, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	arch := "x86"
	switch f.Machine {
	case elf.EM_X86_64:
		arch = "x64"
	case elf.EM_386:
		arch = "x86"
	case elf.EM_AARCH64:
		arch = "arm64"
	case elf.EM_ARM:
		arch = "arm32"
	default:
		return nil, fmt.Errorf("unsupported ELF machine: %s", f.Machine)
	}

	// ELF imageBase: lowest PT_LOAD virtual address (usually 0x400000 for x64, 0x0 for PIE)
	var imageBase uint64
	foundLoad := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			if !foundLoad || p.Vaddr < imageBase {
				imageBase = p.Vaddr
				foundLoad = true
			}
		}
	}

	var sections []xrefSection
	var dataSections []xrefDataSection
	for _, sec := range f.Sections {
		if sec.Flags&elf.SHF_ALLOC == 0 || sec.Type == elf.SHT_NOBITS {
			continue
		}
		// ELF section Addr is absolute VA; convert to RVA relative to imageBase
		if sec.Addr < imageBase || sec.Addr-imageBase > 0xFFFFFFFF {
			continue // skip sections beyond 4GB offset from imageBase
		}
		data, err := sec.Data()
		if err != nil || len(data) == 0 {
			continue
		}
		rva := uint32(sec.Addr - imageBase)
		if sec.Flags&elf.SHF_EXECINSTR == 0 {
			if sec.Type != elf.SHT_RELA && sec.Type != elf.SHT_REL && sec.Type != elf.SHT_DYNSYM && sec.Type != elf.SHT_STRTAB {
				dataSections = append(dataSections, xrefDataSection{name: sec.Name, rva: rva, data: data})
			}
			continue
		}
		sections = append(sections, xrefSection{data: data, rva: rva})
	}

	return &xrefBinary{imageBase: imageBase, arch: arch, sections: sections, format: "ELF",
		dataSections: dataSections, relative: elfRelativeTargets(f, imageBase)}, nil
}

func xrefOpenMachO(path string) (*xrefBinary, error) {
	f, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return xrefFromMachO(f)
}

func xrefFromMachO(f *macho.File) (*xrefBinary, error) {
	arch := "x86"
	switch f.Cpu {
	case macho.CpuAmd64:
		arch = "x64"
	case macho.Cpu386:
		arch = "x86"
	case macho.CpuArm64:
		arch = "arm64"
	case macho.CpuArm:
		arch = "arm32"
	default:
		return nil, fmt.Errorf("unsupported Mach-O CPU: %s", f.Cpu)
	}

	// Mach-O imageBase: lowest __TEXT segment VA
	var imageBase uint64
	foundText := false
	for _, load := range f.Loads {
		if seg, ok := load.(*macho.Segment); ok {
			if seg.Name == "__TEXT" {
				imageBase = seg.Addr
				foundText = true
				break
			}
		}
	}
	if !foundText {
		// Fallback: use 0 as imageBase
		imageBase = 0
	}

	var sections []xrefSection
	var dataSections []xrefDataSection
	for _, sec := range f.Sections {
		// Mach-O executable sections: __TEXT,__text and similar
		// Check segment name or section attributes
		if sec.Seg == "__DATA" || sec.Seg == "__DATA_CONST" {
			if data, err := sec.Data(); err == nil && len(data) > 0 && sec.Addr >= imageBase && sec.Addr-imageBase <= 0xFFFFFFFF {
				dataSections = append(dataSections, xrefDataSection{name: sec.Seg + "," + sec.Name, rva: uint32(sec.Addr - imageBase), data: data})
			}
			continue
		}
		if sec.Seg != "__TEXT" {
			continue
		}
		data, err := sec.Data()
		if err != nil || len(data) == 0 {
			continue
		}
		if sec.Addr < imageBase {
			continue
		}
		offset := sec.Addr - imageBase
		if offset > 0xFFFFFFFF {
			continue // skip sections beyond 4GB offset from imageBase
		}
		rva := uint32(offset)
		sections = append(sections, xrefSection{data: data, rva: rva})
	}

	return &xrefBinary{imageBase: imageBase, arch: arch, sections: sections, format: "Mach-O", dataSections: dataSections}, nil
}

// --- x86/x64 pattern matchers (unchanged logic) ---

// collectXref64 scans x64 code for references and collects typed results.
func collectXref64(data []byte, secRVA uint32, targetRange xrefTargetRange, maxRes, found int, refs []xrefResult) ([]xrefResult, int) {
	dataLen := len(data)
	imageBase := targetRange.imageBase
	// Scanning every byte intentionally finds code after padding or embedded data,
	// but a prefixed instruction can also decode again from a later byte. Its end
	// and resolved target remain identical, which gives us a stable deduplication
	// key without relying on .pdata function boundaries.
	seenDecoded := make(map[xrefDecodedKey]struct{})

	for i := 0; i < dataLen && found < maxRes; i++ {
		instrRVA := secRVA + uint32(i)
		instrVA := imageBase + uint64(instrRVA)

		// Decode RIP-relative memory operands first so all valid opcodes and
		// operand sizes are covered. The byte patterns below remain as a fallback
		// for common forms if x86asm cannot decode a particular byte sequence.
		if mayContainXref64RIP(data[i:]) {
			ref, key, ok := decodeXref64RIP(data[i:], instrRVA, targetRange)
			if ok {
				if _, duplicate := seenDecoded[key]; duplicate {
					continue
				}
				seenDecoded[key] = struct{}{}
				refs = append(refs, ref)
				found++
				continue
			}
		}

		// E8 rel32 -- CALL relative
		if data[i] == 0xE8 && i+5 <= dataLen {
			rel := int32(binary.LittleEndian.Uint32(data[i+1:]))
			decodedRVA := int64(instrRVA) + 5 + int64(rel)
			if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
				refs = append(refs, xrefResult{"CALL", fmt.Sprintf("  0x%x: CALL 0x%x  (E8 relative)\n", instrVA, decodedVA)})
				found++
				continue
			}
		}

		// E9 rel32 -- JMP relative
		if data[i] == 0xE9 && i+5 <= dataLen {
			rel := int32(binary.LittleEndian.Uint32(data[i+1:]))
			decodedRVA := int64(instrRVA) + 5 + int64(rel)
			if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
				refs = append(refs, xrefResult{"JMP", fmt.Sprintf("  0x%x: JMP 0x%x  (E9 relative)\n", instrVA, decodedVA)})
				found++
				continue
			}
		}

		// 0F 80-8F rel32 -- Jcc (conditional jump near)
		if data[i] == 0x0F && i+6 <= dataLen && data[i+1] >= 0x80 && data[i+1] <= 0x8F {
			rel := int32(binary.LittleEndian.Uint32(data[i+2:]))
			decodedRVA := int64(instrRVA) + 6 + int64(rel)
			if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
				name := jccNames[data[i+1]-0x80]
				refs = append(refs, xrefResult{"Jcc", fmt.Sprintf("  0x%x: %s 0x%x  (0F %02X relative)\n", instrVA, name, decodedVA, data[i+1])})
				found++
				continue
			}
		}

		// REX.W LEA reg, [rip+disp32]
		// REX.W=1 && REX.B=0 required: B=1 changes rm=5 from RIP-relative to r13-base.
		if i+7 <= dataLen {
			rex := data[i]
			if (rex&0x49) == 0x48 && data[i+1] == 0x8D {
				modrm := data[i+2]
				mod := modrm >> 6
				rm := modrm & 0x07
				if mod == 0x00 && rm == 0x05 {
					disp := int32(binary.LittleEndian.Uint32(data[i+3:]))
					decodedRVA := int64(instrRVA) + 7 + int64(disp)
					if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
						regIdx := ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07)
						refs = append(refs, xrefResult{"LEA", fmt.Sprintf("  0x%x: LEA %s, [0x%x]  (RIP-relative)\n", instrVA, x64RegName(regIdx), decodedVA)})
						found++
						continue
					}
				}
			}
		}

		// FF 15/25 disp32 -- indirect CALL/JMP [rip+disp32]
		if i+6 <= dataLen && data[i] == 0xFF {
			if data[i+1] == 0x15 || data[i+1] == 0x25 {
				disp := int32(binary.LittleEndian.Uint32(data[i+2:]))
				decodedRVA := int64(instrRVA) + 6 + int64(disp)
				if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
					op := "CALL"
					if data[i+1] == 0x25 {
						op = "JMP"
					}
					refs = append(refs, xrefResult{op, fmt.Sprintf("  0x%x: %s [0x%x]  (indirect RIP-relative)\n", instrVA, op, decodedVA)})
					found++
					continue
				}
			}
		}

		// 68 imm32 -- PUSH (x64: sign-extended to 64-bit)
		// Only matches when targetVA fits in sign-extended int32 range.
		// High-address binaries (imageBase >= 0x80000000) can never match
		// because PUSH imm32 cannot encode addresses above 0x7FFFFFFF.
		if data[i] == 0x68 && i+5 <= dataLen {
			imm := int32(binary.LittleEndian.Uint32(data[i+1:]))
			immVA := uint64(int64(imm))
			if targetRange.containsVA(immVA) {
				if i+5 < dataLen && data[i+5] == 0xC3 {
					refs = append(refs, xrefResult{"PUSH", fmt.Sprintf("  0x%x: PUSH 0x%x; RET  (indirect jump via push+ret)\n", instrVA, immVA)})
				} else {
					refs = append(refs, xrefResult{"PUSH", fmt.Sprintf("  0x%x: PUSH 0x%x  (imm32)\n", instrVA, immVA)})
				}
				found++
				continue
			}
		}

		// REX MOV reg, [rip+disp32] (load).  REX.W selects a 64-bit
		// destination; a non-W REX can still select r8d-r15d.  REX.B=0 is
		// required because B=1 changes rm=5 from RIP-relative to r13-base.
		// REX.X (bit 1) is irrelevant for non-SIB addressing.
		if i+7 <= dataLen {
			rex := data[i]
			if rex >= 0x40 && rex <= 0x4F && rex&0x01 == 0 && data[i+1] == 0x8B {
				modrm := data[i+2]
				mod := modrm >> 6
				rm := modrm & 0x07
				if mod == 0x00 && rm == 0x05 {
					disp := int32(binary.LittleEndian.Uint32(data[i+3:]))
					decodedRVA := int64(instrRVA) + 7 + int64(disp)
					if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
						regIdx := ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07)
						regName := x64RegName32(regIdx)
						if rex&0x08 != 0 {
							regName = x64RegName(regIdx)
						}
						refs = append(refs, xrefResult{"MOV", fmt.Sprintf("  0x%x: MOV %s, [0x%x]  (RIP-relative)\n", instrVA, regName, decodedVA)})
						found++
						continue
					}
				}
			}
		}

		// MOV r32, [rip+disp32] (load).  RIP-relative addressing is independent
		// of operand size, so 8B 05 disp32 (MOV eax, [...]) is a data reference
		// just like its REX.W form above.  In particular, compiler-generated leaf
		// blocks outside a .pdata range commonly use this encoding.
		// If 8B is immediately preceded by a REX prefix, the REX.W case above
		// already decoded the same instruction from its true start.  Do not scan
		// its opcode byte again as a prefix-free instruction.
		if i+6 <= dataLen && data[i] == 0x8B && (i == 0 || data[i-1] < 0x40 || data[i-1] > 0x4F) {
			modrm := data[i+1]
			mod := modrm >> 6
			rm := modrm & 0x07
			if mod == 0x00 && rm == 0x05 {
				disp := int32(binary.LittleEndian.Uint32(data[i+2:]))
				decodedRVA := int64(instrRVA) + 6 + int64(disp)
				if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
					regIdx := (modrm >> 3) & 0x07
					refs = append(refs, xrefResult{"MOV", fmt.Sprintf("  0x%x: MOV %s, [0x%x]  (RIP-relative)\n", instrVA, x64RegName32(regIdx), decodedVA)})
					found++
					continue
				}
			}
		}

		// REX MOV [rip+disp32], reg (store).  As above, a non-W REX is valid
		// for r8d-r15d and still denotes a RIP-relative data reference.
		if i+7 <= dataLen {
			rex := data[i]
			if rex >= 0x40 && rex <= 0x4F && rex&0x01 == 0 && data[i+1] == 0x89 {
				modrm := data[i+2]
				mod := modrm >> 6
				rm := modrm & 0x07
				if mod == 0x00 && rm == 0x05 {
					disp := int32(binary.LittleEndian.Uint32(data[i+3:]))
					decodedRVA := int64(instrRVA) + 7 + int64(disp)
					if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
						regIdx := ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07)
						regName := x64RegName32(regIdx)
						if rex&0x08 != 0 {
							regName = x64RegName(regIdx)
						}
						refs = append(refs, xrefResult{"MOV", fmt.Sprintf("  0x%x: MOV [0x%x], %s  (RIP-relative store)\n", instrVA, decodedVA, regName)})
						found++
						continue
					}
				}
			}
		}

		// MOV [rip+disp32], r32 (store).  This is the prefix-free counterpart
		// of the REX form above and is as common as MOV r32, [rip+disp32].
		if i+6 <= dataLen && data[i] == 0x89 && (i == 0 || data[i-1] < 0x40 || data[i-1] > 0x4F) {
			modrm := data[i+1]
			mod := modrm >> 6
			rm := modrm & 0x07
			if mod == 0x00 && rm == 0x05 {
				disp := int32(binary.LittleEndian.Uint32(data[i+2:]))
				decodedRVA := int64(instrRVA) + 6 + int64(disp)
				if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
					regIdx := (modrm >> 3) & 0x07
					refs = append(refs, xrefResult{"MOV", fmt.Sprintf("  0x%x: MOV [0x%x], %s  (RIP-relative store)\n", instrVA, decodedVA, x64RegName32(regIdx))})
					found++
					continue
				}
			}
		}
	}
	return refs, found
}

type xrefDecodedKey struct {
	endRVA   uint64
	targetVA uint64
}

// mayContainXref64RIP cheaply identifies the ModRM shape used by RIP-relative
// addressing (mod=00, r/m=101). A complete x86 instruction is at most 15 bytes,
// and the ModRM byte must leave room for its four-byte displacement.
func mayContainXref64RIP(data []byte) bool {
	limit := len(data)
	if limit > 15 {
		limit = 15
	}
	for i := 1; i+4 < limit; i++ {
		if data[i]&0xC7 == 0x05 {
			return true
		}
	}
	return false
}

// decodeXref64RIP decodes one possible instruction start and returns a reference
// when it has a RIP-relative memory operand that resolves into targetRange.
func decodeXref64RIP(data []byte, instrRVA uint32, targetRange xrefTargetRange) (xrefResult, xrefDecodedKey, bool) {
	inst, err := x86asm.Decode(data, 64)
	if err != nil || inst.Len <= 0 {
		return xrefResult{}, xrefDecodedKey{}, false
	}

	for _, arg := range inst.Args {
		mem, ok := arg.(x86asm.Mem)
		if !ok || mem.Base != x86asm.RIP {
			continue
		}
		decodedRVA := int64(instrRVA) + int64(inst.Len) + memDisp(mem)
		decodedVA, matched := targetRange.containsRVA(decodedRVA)
		if !matched {
			continue
		}
		instrVA := targetRange.imageBase + uint64(instrRVA)
		asm := x86asm.IntelSyntax(inst, instrVA, nil)
		if split := strings.IndexByte(asm, ' '); split > 0 {
			asm = strings.ToUpper(asm[:split]) + asm[split:]
		} else {
			asm = strings.ToUpper(asm)
		}
		key := xrefDecodedKey{endRVA: uint64(instrRVA) + uint64(inst.Len), targetVA: decodedVA}
		refType := "DATA"
		switch inst.Op {
		case x86asm.CALL:
			refType = "CALL"
		case x86asm.JMP:
			refType = "JMP"
		case x86asm.LEA:
			refType = "LEA"
		case x86asm.MOV:
			refType = "MOV"
		}
		return xrefResult{
			refType: refType,
			line:    fmt.Sprintf("  0x%x: %s  (RIP-relative -> 0x%x)\n", instrVA, asm, decodedVA),
		}, key, true
	}

	return xrefResult{}, xrefDecodedKey{}, false
}

// collectXref32 scans x86 32-bit code for references and collects typed results.
// x86 uses absolute addresses for data refs (A1/A3, FF 15/25, PUSH imm32),
// unlike x64 which uses RIP-relative addressing.
func collectXref32(data []byte, secRVA uint32, targetRange xrefTargetRange, maxRes, found int, refs []xrefResult) ([]xrefResult, int) {
	dataLen := len(data)
	imageBase := targetRange.imageBase

	for i := 0; i < dataLen && found < maxRes; i++ {
		instrRVA := secRVA + uint32(i)
		instrVA := imageBase + uint64(instrRVA)

		// E8/E9 rel32 -- CALL/JMP relative
		if (data[i] == 0xE8 || data[i] == 0xE9) && i+5 <= dataLen {
			rel := int32(binary.LittleEndian.Uint32(data[i+1:]))
			decodedRVA := int64(instrRVA) + 5 + int64(rel)
			if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
				op := "CALL"
				if data[i] == 0xE9 {
					op = "JMP"
				}
				refs = append(refs, xrefResult{op, fmt.Sprintf("  0x%x: %s 0x%x  (relative)\n", instrVA, op, decodedVA)})
				found++
				continue
			}
		}

		// 0F 80-8F rel32 -- Jcc
		if data[i] == 0x0F && i+6 <= dataLen && data[i+1] >= 0x80 && data[i+1] <= 0x8F {
			rel := int32(binary.LittleEndian.Uint32(data[i+2:]))
			decodedRVA := int64(instrRVA) + 6 + int64(rel)
			if decodedVA, ok := targetRange.containsRVA(decodedRVA); ok {
				name := jccNames[data[i+1]-0x80]
				refs = append(refs, xrefResult{"Jcc", fmt.Sprintf("  0x%x: %s 0x%x  (relative)\n", instrVA, name, decodedVA)})
				found++
				continue
			}
		}

		// FF 15 [abs32] -- CALL [addr] (indirect, e.g. IAT/GOT)
		// FF 25 [abs32] -- JMP  [addr] (indirect, e.g. IAT thunk/PLT)
		if data[i] == 0xFF && i+6 <= dataLen && (data[i+1] == 0x15 || data[i+1] == 0x25) {
			addr := binary.LittleEndian.Uint32(data[i+2:])
			if targetRange.containsVA(uint64(addr)) {
				op := "CALL"
				if data[i+1] == 0x25 {
					op = "JMP"
				}
				refs = append(refs, xrefResult{op, fmt.Sprintf("  0x%x: %s [0x%x]  (indirect absolute)\n", instrVA, op, addr)})
				found++
				continue
			}
		}

		// A1 [abs32] -- MOV EAX, [addr]
		// A3 [abs32] -- MOV [addr], EAX
		if (data[i] == 0xA1 || data[i] == 0xA3) && i+5 <= dataLen {
			addr := binary.LittleEndian.Uint32(data[i+1:])
			if targetRange.containsVA(uint64(addr)) {
				op := "MOV EAX, [0x%x]"
				if data[i] == 0xA3 {
					op = "MOV [0x%x], EAX"
				}
				refs = append(refs, xrefResult{"MOV", fmt.Sprintf("  0x%x: "+op+"  (absolute)\n", instrVA, addr)})
				found++
				continue
			}
		}

		// 68 imm32 -- PUSH
		if data[i] == 0x68 && i+5 <= dataLen {
			imm := binary.LittleEndian.Uint32(data[i+1:])
			if targetRange.containsVA(uint64(imm)) {
				if i+5 < dataLen && data[i+5] == 0xC3 {
					refs = append(refs, xrefResult{"PUSH", fmt.Sprintf("  0x%x: PUSH 0x%x; RET  (indirect jump via push+ret)\n", instrVA, imm)})
				} else {
					refs = append(refs, xrefResult{"PUSH", fmt.Sprintf("  0x%x: PUSH 0x%x  (absolute)\n", instrVA, imm)})
				}
				found++
				continue
			}
		}
	}
	return refs, found
}

// --- ARM64 pattern matcher ---

// collectXrefARM64 scans AArch64 code for references to targetRVA.
// ARM64 instructions are fixed 4 bytes. Key patterns:
//   - BL imm26: direct call (4-byte aligned, +/-128MB range)
//   - B  imm26: direct jump
//   - B.cond imm19: conditional branch
//   - ADRP+ADD/LDR: page-relative data reference (2-instruction pair)
func collectXrefARM64(data []byte, secRVA uint32, targetRange xrefTargetRange, maxRes, found int, refs []xrefResult) ([]xrefResult, int) {
	imageBase := targetRange.imageBase
	startPage := targetRange.startVA &^ 0xFFF
	endPage := targetRange.endVA &^ 0xFFF

	for i := 0; i+4 <= len(data) && found < maxRes; i += 4 {
		instrRVA := secRVA + uint32(i)
		instrVA := imageBase + uint64(instrRVA)
		instr := binary.LittleEndian.Uint32(data[i:])

		// BL imm26 -- 1001 01ii iiii iiii iiii iiii iiii iiii
		if instr>>26 == 0x25 {
			imm26 := int32(instr&0x03FFFFFF) << 6 >> 6 // sign-extend 26-bit
			decodedVA := instrVA + uint64(int64(imm26)*4)
			if targetRange.containsVA(decodedVA) {
				refs = append(refs, xrefResult{"BL", fmt.Sprintf("  0x%x: BL 0x%x\n", instrVA, decodedVA)})
				found++
				continue
			}
		}

		// B imm26 -- 0001 01ii iiii iiii iiii iiii iiii iiii
		if instr>>26 == 0x05 {
			imm26 := int32(instr&0x03FFFFFF) << 6 >> 6
			decodedVA := instrVA + uint64(int64(imm26)*4)
			if targetRange.containsVA(decodedVA) {
				refs = append(refs, xrefResult{"B", fmt.Sprintf("  0x%x: B 0x%x\n", instrVA, decodedVA)})
				found++
				continue
			}
		}

		// B.cond imm19 -- 0101 0100 iiii iiii iiii iiii iii0 cccc
		if instr&0xFF000010 == 0x54000000 {
			imm19 := int32((instr>>5)&0x7FFFF) << 13 >> 13
			decodedVA := instrVA + uint64(int64(imm19)*4)
			if targetRange.containsVA(decodedVA) {
				cond := arm64CondName(instr & 0x0F)
				refs = append(refs, xrefResult{"B", fmt.Sprintf("  0x%x: B.%s 0x%x\n", instrVA, cond, decodedVA)})
				found++
				continue
			}
		}

		// ADRP Xd, page -- 1ii1 0000 iiii iiii iiii iiii iiid dddd
		// Followed by ADD Xd, Xd, #offset or LDR Xd, [Xd, #offset]
		if instr&0x9F000000 == 0x90000000 {
			immLo := (instr >> 29) & 0x03
			immHi := int32((instr>>5)&0x7FFFF) << 13 >> 13
			adrpPage := (instrVA &^ 0xFFF) + uint64(int64(immHi)<<14|int64(immLo)<<12)

			if adrpPage >= startPage && adrpPage <= endPage && i+8 <= len(data) {
				nextInstr := binary.LittleEndian.Uint32(data[i+4:])
				rd := instr & 0x1F

				// ADD Xd, Xn, #imm12 -- 1001 0001 00ii iiii iiii iinn nnnd dddd
				if nextInstr&0xFFC00000 == 0x91000000 {
					nextRd := nextInstr & 0x1F
					nextRn := (nextInstr >> 5) & 0x1F
					if nextRd == rd && nextRn == rd {
						imm12 := (nextInstr >> 10) & 0xFFF
						fullAddr := adrpPage + uint64(imm12)
						if targetRange.containsVA(fullAddr) {
							refs = append(refs, xrefResult{"ADRP", fmt.Sprintf("  0x%x: ADRP+ADD -> 0x%x\n", instrVA, fullAddr)})
							found++
							continue
						}
					}
				}

				// LDR Xt, [Xn, #imm12*8] -- 1111 1001 01ii iiii iiii iinn nnnd dddd (64-bit)
				if nextInstr&0xFFC00000 == 0xF9400000 {
					nextRn := (nextInstr >> 5) & 0x1F
					if nextRn == rd {
						imm12 := (nextInstr >> 10) & 0xFFF
						fullAddr := adrpPage + uint64(imm12)*8
						if targetRange.containsVA(fullAddr) {
							refs = append(refs, xrefResult{"ADRP", fmt.Sprintf("  0x%x: ADRP+LDR -> [0x%x]\n", instrVA, fullAddr)})
							found++
							continue
						}
					}
				}

				// LDR Wt, [Xn, #imm12*4] -- 1011 1001 01ii iiii iiii iinn nnnd dddd (32-bit)
				if nextInstr&0xFFC00000 == 0xB9400000 {
					nextRn := (nextInstr >> 5) & 0x1F
					if nextRn == rd {
						imm12 := (nextInstr >> 10) & 0xFFF
						fullAddr := adrpPage + uint64(imm12)*4
						if targetRange.containsVA(fullAddr) {
							refs = append(refs, xrefResult{"ADRP", fmt.Sprintf("  0x%x: ADRP+LDR -> [0x%x]\n", instrVA, fullAddr)})
							found++
							continue
						}
					}
				}
			}
		}
	}
	return refs, found
}

// --- ARM32 pattern matcher ---

// collectXrefARM32 scans ARM32 code for references to targetRVA.
// ARM32 instructions are fixed 4 bytes. Key patterns:
//   - BL imm24: direct call (+/-32MB range)
//   - B  imm24: direct jump
func collectXrefARM32(data []byte, secRVA uint32, targetRange xrefTargetRange, maxRes, found int, refs []xrefResult) ([]xrefResult, int) {
	imageBase := targetRange.imageBase

	for i := 0; i+4 <= len(data) && found < maxRes; i += 4 {
		instrRVA := secRVA + uint32(i)
		instrVA := imageBase + uint64(instrRVA)
		instr := binary.LittleEndian.Uint32(data[i:])

		// BL imm24 -- cccc 1011 iiii iiii iiii iiii iiii iiii
		// B  imm24 -- cccc 1010 iiii iiii iiii iiii iiii iiii
		opBits := (instr >> 24) & 0x0F
		if opBits == 0x0B || opBits == 0x0A {
			imm24 := int32(instr&0x00FFFFFF) << 8 >> 8 // sign-extend 24-bit
			// ARM32: PC = instrAddr + 8 (pipeline offset)
			decodedVA := instrVA + 8 + uint64(int64(imm24)*4)
			if targetRange.containsVA(decodedVA) {
				op := "B"
				if opBits == 0x0B {
					op = "BL"
				}
				refs = append(refs, xrefResult{op, fmt.Sprintf("  0x%x: %s 0x%x\n", instrVA, op, decodedVA)})
				found++
				continue
			}
		}
	}
	return refs, found
}

// --- Helpers ---

var jccNames = [16]string{
	"JO", "JNO", "JB", "JNB", "JZ", "JNZ", "JBE", "JNBE",
	"JS", "JNS", "JP", "JNP", "JL", "JNL", "JLE", "JNLE",
}

func x64RegName(idx byte) string {
	names := [16]string{
		"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
		"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
	}
	if idx < 16 {
		return names[idx]
	}
	return fmt.Sprintf("r%d", idx)
}

func x64RegName32(idx byte) string {
	names := [16]string{
		"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
		"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
	}
	if idx < byte(len(names)) {
		return names[idx]
	}
	return fmt.Sprintf("r%dd", idx)
}

func arm64CondName(cond uint32) string {
	names := [16]string{
		"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
		"hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
	}
	if cond < 16 {
		return names[cond]
	}
	return fmt.Sprintf("cond%d", cond)
}
