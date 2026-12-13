package analyze

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agent-tool/common"
)

// opPEInfo parses PE (Portable Executable) headers and displays
// machine type, image base, entry point, sections, imports, and exports.
func opPEInfo(input AnalyzeInput) (string, error) {
	// Keep direct package callers consistent with the MCP handler defaults.
	if input.MaxResults <= 0 {
		input.MaxResults = defaultPEImportResults
	}
	if input.MaxOutputChars <= 0 {
		input.MaxOutputChars = defaultAnalyzeOutputChars
	}
	f, err := pe.Open(input.FilePath)
	if err != nil {
		return "", fmt.Errorf("not a valid PE file: %w", err)
	}
	defer f.Close()

	var sb strings.Builder

	// Machine type
	machineNames := map[uint16]string{
		0x14c:  "i386 (x86)",
		0x8664: "AMD64 (x64)",
		0xaa64: "ARM64",
	}
	machine := f.FileHeader.Machine
	machineName := machineNames[machine]
	if machineName == "" {
		machineName = fmt.Sprintf("0x%x", machine)
	}
	sb.WriteString(fmt.Sprintf("Machine: %s\n", machineName))

	// PE timestamp (build time)
	ts := f.FileHeader.TimeDateStamp
	if ts > 0 {
		t := time.Unix(int64(ts), 0).UTC()
		sb.WriteString(fmt.Sprintf("Timestamp: 0x%08x (%s)\n", ts, t.Format("2006-01-02 15:04:05 UTC")))
	}

	// File header characteristics (decoded)
	sb.WriteString(fmt.Sprintf("Characteristics: 0x%x", f.FileHeader.Characteristics))
	if chFlags := decodeFileCharacteristics(f.FileHeader.Characteristics); chFlags != "" {
		sb.WriteString(fmt.Sprintf(" [%s]", chFlags))
	}
	sb.WriteString("\n")

	// Image base and entry point from optional header
	var imageBase uint64
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		imageBase = uint64(oh.ImageBase)
		sb.WriteString(fmt.Sprintf("Image Base: 0x%x\n", oh.ImageBase))
		sb.WriteString(fmt.Sprintf("Entry Point RVA: 0x%x\n", oh.AddressOfEntryPoint))
		sb.WriteString(fmt.Sprintf("Section Alignment: 0x%x\n", oh.SectionAlignment))
		sb.WriteString(fmt.Sprintf("File Alignment: 0x%x\n", oh.FileAlignment))
		sb.WriteString(fmt.Sprintf("Image Size: 0x%x\n", oh.SizeOfImage))
		sb.WriteString(fmt.Sprintf("Subsystem: %s\n", peSubsystemName(oh.Subsystem)))
		// DllCharacteristics — security mitigations
		sb.WriteString(fmt.Sprintf("DllCharacteristics: 0x%x\n", oh.DllCharacteristics))
		decodeDllCharacteristics(oh.DllCharacteristics, &sb)
	case *pe.OptionalHeader64:
		imageBase = oh.ImageBase
		sb.WriteString(fmt.Sprintf("Image Base: 0x%x\n", oh.ImageBase))
		sb.WriteString(fmt.Sprintf("Entry Point RVA: 0x%x\n", oh.AddressOfEntryPoint))
		sb.WriteString(fmt.Sprintf("Section Alignment: 0x%x\n", oh.SectionAlignment))
		sb.WriteString(fmt.Sprintf("File Alignment: 0x%x\n", oh.FileAlignment))
		sb.WriteString(fmt.Sprintf("Image Size: 0x%x\n", oh.SizeOfImage))
		sb.WriteString(fmt.Sprintf("Subsystem: %s\n", peSubsystemName(oh.Subsystem)))
		// DllCharacteristics — security mitigations
		sb.WriteString(fmt.Sprintf("DllCharacteristics: 0x%x\n", oh.DllCharacteristics))
		decodeDllCharacteristics(oh.DllCharacteristics, &sb)
	}

	if v := input.view; v != nil {
		v.report(sb.String())
		sb.Reset()
	}
	// Sections
	filterSection := strings.TrimSpace(input.Section)
	sb.WriteString(fmt.Sprintf("\nSections (%d):\n", len(f.Sections)))
	sb.WriteString(fmt.Sprintf("  %-10s %-12s %-12s %-12s %-12s %s\n",
		"Name", "VirtAddr", "VirtSize", "RawOffset", "RawSize", "Perms"))

	for _, s := range f.Sections {
		name := s.Name
		if filterSection != "" && !strings.EqualFold(name, filterSection) {
			continue
		}
		flags := peSectionFlags(s.Characteristics)
		if v := input.view; v != nil {
			row := resultRow{"kind": "section", "name": name, "offset": s.Offset, "size": s.Size, "virtual_size": s.VirtualSize, "permissions": flags}
			v.address(row, "", imageBase+uint64(s.VirtualAddress))
			v.add(row)
		}
		sb.WriteString(fmt.Sprintf("  %-10s 0x%-10x 0x%-10x 0x%-10x 0x%-10x %s",
			name, s.VirtualAddress, s.VirtualSize,
			s.Offset, s.Size, flags))

		// RWX warning: sections that are both writable and executable are suspicious
		// (common in packed/encrypted binaries, shellcode, or self-modifying code)
		const IMAGE_SCN_MEM_WRITE = 0x80000000
		const IMAGE_SCN_MEM_EXECUTE = 0x20000000
		if s.Characteristics&IMAGE_SCN_MEM_WRITE != 0 && s.Characteristics&IMAGE_SCN_MEM_EXECUTE != 0 {
			sb.WriteString("  ⚠ W+X")
		}
		sb.WriteString("\n")
	}

	// RVA to file offset conversion if requested
	if input.view != nil {
		sb.Reset()
	}
	if input.RVA != "" {
		rvaStr := strings.TrimPrefix(input.RVA, "0x")
		rvaStr = strings.TrimPrefix(rvaStr, "0X")
		rva, err := strconv.ParseUint(rvaStr, 16, 32)
		if err != nil {
			sb.WriteString(fmt.Sprintf("\nInvalid RVA value: %s (expected 32-bit hex, e.g. '0x36A20')\n", input.RVA))
		} else {
			fileOff, secName, err := rvaToFileOffset(f, uint32(rva))
			if err != nil {
				sb.WriteString(fmt.Sprintf("\nRVA 0x%x: %v\n", rva, err))
			} else {
				if v := input.view; v != nil {
					row := resultRow{"kind": "mapping", "offset": fileOff, "section": secName}
					v.address(row, "", imageBase+rva)
					v.add(row)
				} else {
					sb.WriteString(fmt.Sprintf("\nRVA 0x%x → File offset 0x%x (section: %s, runtime addr: 0x%x)\n",
						rva, fileOff, secName, imageBase+rva))
				}
			}
		}
	}

	// Imports with IAT VA -- parse Import Directory for per-function IAT slot addresses
	parseImportsWithIAT(f, imageBase, &sb, input.ResultOffset, input.MaxResults, input.MaxOutputChars, input.FilePath, input.view)

	// Exports (manually parse export directory for DLLs)
	exports := parseExports(f)
	if len(exports) > 0 {
		sb.WriteString(fmt.Sprintf("\nExports (%d):\n", len(exports)))
		shown := 0
		for _, exp := range exports {
			if v := input.view; v != nil {
				row := resultRow{"kind": "export", "ordinal": exp.ordinal}
				v.address(row, "", imageBase+uint64(exp.rva))
				if exp.forwarder {
					row["forwarder"] = readPEString(f, exp.rva)
				}
				v.addText(row, "name", exp.displayName())
				if v.err != nil {
					return "", v.err
				}
				continue
			}
			if exp.forwarder {
				sb.WriteString(fmt.Sprintf("  0x%x  Ord %d  %s -> %s (forwarder)\n", exp.rva, exp.ordinal, exp.displayName(), readPEString(f, exp.rva)))
			} else {
				sb.WriteString(fmt.Sprintf("  0x%x  Ord %d  %s\n", exp.rva, exp.ordinal, exp.displayName()))
			}
			shown++
			if shown >= 200 {
				sb.WriteString(fmt.Sprintf("  ... +%d more\n", len(exports)-shown))
				break
			}
		}
	}

	// Delay imports -- DLLs loaded on first call, not at startup
	parseDelayImports(f, &sb, input.FilePath)

	// TLS callbacks -- code that runs before main(), often used for anti-debug
	parseTLSCallbacks(f, imageBase, &sb)

	// Debug directory -- PDB path, GUID, age for symbol server lookups
	parseDebugDirectory(f, &sb)

	// Load config -- SEH, CFG, security cookie
	parseLoadConfig(f, &sb)

	// .pdata function list when section=".pdata" is requested
	if strings.EqualFold(filterSection, ".pdata") {
		parsePdataFunctionList(f, imageBase, &sb, input.view)
	}

	// Auto-disassemble entry point when section=".text" is requested
	if strings.EqualFold(filterSection, ".text") {
		parseTextEntryDisasm(f, imageBase, input, &sb)
	}

	if input.view != nil {
		input.view.report(sb.String())
		return "", nil
	}
	result, _ := common.TruncateRunes(sb.String(), input.MaxOutputChars, "\n[Output truncated; use section/result_offset/max_results to continue]")
	return result, nil
}

// parseTextEntryDisasm auto-disassembles from the entry point when section=".text" is filtered.
func parseTextEntryDisasm(f *pe.File, imageBase uint64, input AnalyzeInput, sb *strings.Builder) {
	var entryRVA uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		entryRVA = oh.AddressOfEntryPoint
	case *pe.OptionalHeader64:
		entryRVA = oh.AddressOfEntryPoint
	}
	if entryRVA == 0 {
		return
	}

	count := input.Count
	if count <= 0 {
		count = 30 // fewer by default for pe_info context
	}
	if count > maxDisasmCount {
		count = maxDisasmCount
	}

	mode := 64
	if f.FileHeader.Machine == 0x14c {
		mode = 32
	}

	fileOff, _, err := rvaToFileOffset(f, entryRVA)
	if err != nil {
		return
	}

	disasmInput := AnalyzeInput{
		FilePath: input.FilePath,
		Offset:   int(fileOff),
		Count:    count,
		Mode:     mode,
		Arch:     "x86",
		VA:       fmt.Sprintf("0x%x", imageBase+uint64(entryRVA)),
	}

	disasm, disErr := opDisassemble(disasmInput)
	if disErr != nil {
		return
	}

	sb.WriteString(fmt.Sprintf("\nEntry Point Disassembly (VA: 0x%x, first %d instructions):\n", imageBase+uint64(entryRVA), count))
	for _, line := range strings.Split(disasm, "\n") {
		if line != "" && !strings.HasPrefix(line, "(") {
			sb.WriteString("  " + line + "\n")
		}
	}
}

// parsePdataFunctionList outputs all RUNTIME_FUNCTION entries from .pdata as a function table.
func parsePdataFunctionList(f *pe.File, imageBase uint64, sb *strings.Builder, v *analysisView) {
	oh64, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		sb.WriteString("\n.pdata function table requires x64 PE\n")
		return
	}
	if len(oh64.DataDirectory) <= 3 {
		sb.WriteString("\nNo Exception Table in PE\n")
		return
	}
	excDir := oh64.DataDirectory[3]
	if excDir.VirtualAddress == 0 || excDir.Size == 0 {
		sb.WriteString("\nException Table (.pdata) is empty\n")
		return
	}

	// Find section containing .pdata
	var pdataData []byte
	for _, s := range f.Sections {
		if excDir.VirtualAddress >= s.VirtualAddress &&
			excDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			secData, err := s.Data()
			if err != nil {
				sb.WriteString(fmt.Sprintf("\nCannot read .pdata section: %v\n", err))
				return
			}
			off := excDir.VirtualAddress - s.VirtualAddress
			end := off + excDir.Size
			if int(end) > len(secData) {
				end = uint32(len(secData))
			}
			pdataData = secData[off:end]
			break
		}
	}

	entryCount := len(pdataData) / 12
	if entryCount == 0 {
		sb.WriteString("\n.pdata has no entries\n")
		return
	}

	sb.WriteString(fmt.Sprintf("\nFunction Table (.pdata, %d entries):\n", entryCount))
	sb.WriteString(fmt.Sprintf("  %-20s %-20s %-10s %s\n", "Start VA", "End VA", "Size", "Unwind RVA"))

	shown := 0
	const maxShown = 500
	for i := 0; i < entryCount; i++ {
		off := i * 12
		begin := binary.LittleEndian.Uint32(pdataData[off:])
		end := binary.LittleEndian.Uint32(pdataData[off+4:])
		unwind := binary.LittleEndian.Uint32(pdataData[off+8:])

		if begin >= end {
			continue // skip corrupted entries
		}

		size := end - begin
		if v != nil {
			row := resultRow{"kind": "function", "size": size, "unwind_rva": fmt.Sprintf("%#x", unwind)}
			v.address(row, "", imageBase+uint64(begin))
			v.address(row, "end_", imageBase+uint64(end))
			v.add(row)
			if v.err != nil {
				return
			}
			continue
		}
		sb.WriteString(fmt.Sprintf("  0x%-18x 0x%-18x %-10d 0x%x\n",
			imageBase+uint64(begin), imageBase+uint64(end), size, unwind))
		shown++
		if shown >= maxShown {
			sb.WriteString(fmt.Sprintf("  ... truncated at %d entries (total: %d)\n", maxShown, entryCount))
			break
		}
	}
}

// peSectionFlags converts PE section characteristics to a human-readable permission string.
func peSectionFlags(ch uint32) string {
	var parts []string
	if ch&0x40000000 != 0 { // IMAGE_SCN_MEM_READ
		parts = append(parts, "R")
	}
	if ch&0x80000000 != 0 { // IMAGE_SCN_MEM_WRITE
		parts = append(parts, "W")
	}
	if ch&0x20000000 != 0 { // IMAGE_SCN_MEM_EXECUTE
		parts = append(parts, "X")
	}
	if ch&0x00000020 != 0 { // IMAGE_SCN_CNT_CODE
		parts = append(parts, "CODE")
	}
	if ch&0x00000040 != 0 { // IMAGE_SCN_CNT_INITIALIZED_DATA
		parts = append(parts, "DATA")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%x", ch)
	}
	return strings.Join(parts, " ")
}

// rvaToFileOffset converts an RVA to a file offset using section headers.
func rvaToFileOffset(f *pe.File, rva uint32) (uint32, string, error) {
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			fileOff := rva - s.VirtualAddress + s.Offset
			return fileOff, s.Name, nil
		}
	}
	return 0, "", fmt.Errorf("RVA 0x%x not found in any section", rva)
}

// exportEntry describes one entry from the PE export directory. DLLs that export
// purely by ordinal (NumberOfNames == 0, e.g. Diablo II's D2*.dll) have an empty
// name -- displayName() then synthesizes "Ordinal_<n>". rva is a ground-truth
// function start unless forwarder is set (or the RVA points at data).
type exportEntry struct {
	ordinal   uint32 // biased ordinal (Base + function-table index)
	rva       uint32 // function RVA, or forwarder-string RVA when forwarder is true
	name      string // exported name; "" for ordinal-only exports
	forwarder bool   // rva points inside the export dir -> "OTHER.Func" string, not code
}

// displayName returns the export's name, or a synthesized "Ordinal_<n>" for
// ordinal-only exports, so output and symbol maps always have a usable label.
func (e exportEntry) displayName() string {
	if e.name != "" {
		return e.name
	}
	return fmt.Sprintf("Ordinal_%d", e.ordinal)
}

// parseExports reads the PE export directory to list exported functions.
// Go's debug/pe doesn't expose exports, so we parse manually.
//
// It iterates AddressOfFunctions (the function table) rather than the name
// table: every non-zero slot is an export at ordinal Base+index, which is the
// authoritative set of exported function starts. Named exports (AddressOfNames)
// are only a subset and are absent entirely in ordinal-only DLLs -- the previous
// name-table-driven parser returned nothing for those (Diablo II's D2Game.dll
// etc.), silently denying callers any export ground truth.
func parseExports(f *pe.File) []exportEntry {
	var dataDir pe.DataDirectory

	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 0 {
			dataDir = oh.DataDirectory[0] // IMAGE_DIRECTORY_ENTRY_EXPORT
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 0 {
			dataDir = oh.DataDirectory[0]
		}
	default:
		return nil
	}

	if dataDir.VirtualAddress == 0 || dataDir.Size == 0 {
		return nil
	}

	// Find section containing export directory
	var exportSection *pe.Section
	for _, s := range f.Sections {
		if dataDir.VirtualAddress >= s.VirtualAddress &&
			dataDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			exportSection = s
			break
		}
	}
	if exportSection == nil {
		return nil
	}

	sectionData, err := exportSection.Data()
	if err != nil {
		return nil
	}

	// Offset within section
	dirOff := dataDir.VirtualAddress - exportSection.VirtualAddress
	if int(dirOff)+40 > len(sectionData) {
		return nil
	}

	// IMAGE_EXPORT_DIRECTORY: Base@+16, NumberOfFunctions@+20, NumberOfNames@+24,
	// AddressOfFunctions@+28, AddressOfNames@+32, AddressOfNameOrdinals@+36.
	ordinalBase := binary.LittleEndian.Uint32(sectionData[dirOff+16:])
	numFuncs := binary.LittleEndian.Uint32(sectionData[dirOff+20:])
	numNames := binary.LittleEndian.Uint32(sectionData[dirOff+24:])
	addrOfFunctions := binary.LittleEndian.Uint32(sectionData[dirOff+28:])
	addrOfNames := binary.LittleEndian.Uint32(sectionData[dirOff+32:])
	addrOfOrdinals := binary.LittleEndian.Uint32(sectionData[dirOff+36:])

	// Sanity: malformed PE can have huge counts -> excessive allocation.
	if numFuncs == 0 || numFuncs > 100000 || numNames > 100000 {
		return nil
	}
	// AddressOfFunctions must lie within the export section (tables are colocated)
	// and the whole table must fit -- guards uint32 underflow and OOB reads.
	if addrOfFunctions < exportSection.VirtualAddress {
		return nil
	}
	funcTableOff := addrOfFunctions - exportSection.VirtualAddress
	if int(funcTableOff)+int(numFuncs)*4 > len(sectionData) {
		return nil
	}

	// Build (function-table index -> name) from the name/ordinal tables.
	// AddressOfNameOrdinals[i] is the UNBIASED index into AddressOfFunctions for
	// the i-th name -- not the biased ordinal. Keyed by uint32 to avoid collisions
	// when numFuncs exceeds 65535 (low ordinal base + high ordinals).
	nameByIndex := make(map[uint32]string)
	if numNames > 0 && addrOfNames >= exportSection.VirtualAddress && addrOfOrdinals >= exportSection.VirtualAddress {
		nameTableOff := addrOfNames - exportSection.VirtualAddress
		ordTableOff := addrOfOrdinals - exportSection.VirtualAddress
		if int(nameTableOff)+int(numNames)*4 <= len(sectionData) &&
			int(ordTableOff)+int(numNames)*2 <= len(sectionData) {
			for i := uint32(0); i < numNames; i++ {
				nameRVA := binary.LittleEndian.Uint32(sectionData[nameTableOff+i*4:])
				idx := uint32(binary.LittleEndian.Uint16(sectionData[ordTableOff+i*2:]))
				if name := readPEString(f, nameRVA); name != "" {
					nameByIndex[idx] = name
				}
			}
		}
	}

	// Iterate the function table: every non-zero slot is an export at
	// ordinal = ordinalBase + index (the ground truth for function starts).
	dirStart := dataDir.VirtualAddress
	dirEnd := dataDir.VirtualAddress + dataDir.Size
	var entries []exportEntry
	for i := uint32(0); i < numFuncs; i++ {
		funcRVA := binary.LittleEndian.Uint32(sectionData[funcTableOff+i*4:])
		if funcRVA == 0 {
			continue // empty ordinal slot
		}
		// Forwarder: RVA points inside the export directory (an "OTHER.Func" string).
		forwarder := funcRVA >= dirStart && funcRVA < dirEnd
		entries = append(entries, exportEntry{
			ordinal:   ordinalBase + i,
			rva:       funcRVA,
			name:      nameByIndex[i],
			forwarder: forwarder,
		})
	}

	return entries
}

// parseTLSCallbacks extracts TLS callback addresses from the PE TLS directory
// (DataDirectory[9]). TLS callbacks execute before the entry point, making them
// a common vector for anti-debugging and anti-tampering code.
func parseTLSCallbacks(f *pe.File, imageBase uint64, sb *strings.Builder) {
	var tlsDir pe.DataDirectory
	var is64 bool
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 9 {
			tlsDir = oh.DataDirectory[9]
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 9 {
			tlsDir = oh.DataDirectory[9]
		}
		is64 = true
	}

	if tlsDir.VirtualAddress == 0 || tlsDir.Size == 0 {
		return
	}

	// Find section containing TLS directory
	var sec *pe.Section
	for _, s := range f.Sections {
		if tlsDir.VirtualAddress >= s.VirtualAddress &&
			tlsDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			sec = s
			break
		}
	}
	if sec == nil {
		return
	}

	secData, err := sec.Data()
	if err != nil {
		return
	}

	dirOff := tlsDir.VirtualAddress - sec.VirtualAddress

	// IMAGE_TLS_DIRECTORY32/64: callback array pointer is at offset 12 (32-bit) or 24 (64-bit)
	var callbacksVA uint64
	if is64 {
		if int(dirOff)+40 > len(secData) {
			return
		}
		callbacksVA = binary.LittleEndian.Uint64(secData[dirOff+24:])
	} else {
		if int(dirOff)+24 > len(secData) {
			return
		}
		callbacksVA = uint64(binary.LittleEndian.Uint32(secData[dirOff+12:]))
	}

	if callbacksVA == 0 {
		return
	}

	// Convert VA to RVA, then find in sections
	if callbacksVA < imageBase {
		return
	}
	callbacksRVA := uint32(callbacksVA - imageBase)
	var cbSec *pe.Section
	for _, s := range f.Sections {
		if callbacksRVA >= s.VirtualAddress &&
			callbacksRVA < s.VirtualAddress+s.VirtualSize {
			cbSec = s
			break
		}
	}
	if cbSec == nil {
		return
	}

	cbData, err := cbSec.Data()
	if err != nil {
		return
	}

	cbOff := callbacksRVA - cbSec.VirtualAddress

	// Read callback addresses until null terminator
	var callbacks []uint64
	ptrSize := 4
	if is64 {
		ptrSize = 8
	}

	for i := 0; i < 100; i++ { // safety limit
		off := int(cbOff) + i*ptrSize
		if off+ptrSize > len(cbData) {
			break
		}
		var addr uint64
		if is64 {
			addr = binary.LittleEndian.Uint64(cbData[off:])
		} else {
			addr = uint64(binary.LittleEndian.Uint32(cbData[off:]))
		}
		if addr == 0 {
			break
		}
		callbacks = append(callbacks, addr)
	}

	if len(callbacks) == 0 {
		return
	}

	sb.WriteString(fmt.Sprintf("\n⚠ TLS Callbacks (%d) — execute before main():\n", len(callbacks)))
	for i, cb := range callbacks {
		if cb < imageBase {
			sb.WriteString(fmt.Sprintf("  [%d] VA: 0x%x (invalid: below image base)\n", i, cb))
			continue
		}
		rva := cb - imageBase
		sb.WriteString(fmt.Sprintf("  [%d] VA: 0x%x (RVA: 0x%x)\n", i, cb, rva))
	}
}

// parseDebugDirectory extracts PE debug directory entries (DataDirectory[6]).
// The most important is CodeView (type 2) which contains PDB path, GUID, and age
// needed for downloading matching symbols from a symbol server.
func parseDebugDirectory(f *pe.File, sb *strings.Builder) {
	var debugDir pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 6 {
			debugDir = oh.DataDirectory[6]
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 6 {
			debugDir = oh.DataDirectory[6]
		}
	}

	if debugDir.VirtualAddress == 0 || debugDir.Size == 0 {
		return
	}

	// Find section containing debug directory
	var sec *pe.Section
	for _, s := range f.Sections {
		if debugDir.VirtualAddress >= s.VirtualAddress &&
			debugDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			sec = s
			break
		}
	}
	if sec == nil {
		return
	}

	secData, err := sec.Data()
	if err != nil {
		return
	}

	dirOff := debugDir.VirtualAddress - sec.VirtualAddress

	// Each IMAGE_DEBUG_DIRECTORY is 28 bytes
	numEntries := debugDir.Size / 28
	if numEntries > 20 { // sanity limit
		numEntries = 20
	}

	debugTypeNames := map[uint32]string{
		0:  "UNKNOWN",
		1:  "COFF",
		2:  "CODEVIEW",
		3:  "FPO",
		4:  "MISC",
		5:  "EXCEPTION",
		6:  "FIXUP",
		7:  "OMAP_TO_SRC",
		8:  "OMAP_FROM_SRC",
		9:  "BORLAND",
		10: "RESERVED10",
		11: "CLSID",
		12: "VC_FEATURE",
		13: "POGO",
		14: "ILTCG",
		16: "REPRO",
	}

	sb.WriteString(fmt.Sprintf("\nDebug Directory (%d entries):\n", numEntries))

	for i := uint32(0); i < numEntries; i++ {
		entryOff := dirOff + i*28
		if int(entryOff)+28 > len(secData) {
			break
		}

		debugType := binary.LittleEndian.Uint32(secData[entryOff+12:])
		sizeOfData := binary.LittleEndian.Uint32(secData[entryOff+16:])
		// addressOfRawData is RVA, pointerToRawData is file offset
		pointerToRawData := binary.LittleEndian.Uint32(secData[entryOff+24:])

		typeName := debugTypeNames[debugType]
		if typeName == "" {
			typeName = fmt.Sprintf("Type_%d", debugType)
		}

		sb.WriteString(fmt.Sprintf("  [%d] %s (size: %d, file offset: 0x%x)\n",
			i, typeName, sizeOfData, pointerToRawData))

		// Parse CodeView data for PDB info
		if debugType == 2 && sizeOfData > 24 {
			parseCodeView(f, sec, pointerToRawData, sizeOfData, sb)
		}

		// Parse REPRO (deterministic build hash)
		if debugType == 16 && sizeOfData > 0 {
			sb.WriteString("       (Deterministic/reproducible build)\n")
		}
	}
}

// parseCodeView extracts PDB path, GUID, and age from a CodeView debug entry.
// Format: "RSDS" signature (4) + GUID (16) + Age (4) + PDB path (null-terminated).
func parseCodeView(f *pe.File, debugSec *pe.Section, fileOffset, size uint32, sb *strings.Builder) {
	if size > 1024 {
		size = 1024 // PDB path shouldn't be this long
	}

	// CodeView data might be in a different section than the debug directory,
	// so find it by file offset
	for _, s := range f.Sections {
		if fileOffset >= s.Offset && fileOffset < s.Offset+s.Size {
			secData, err := s.Data()
			if err != nil {
				return
			}
			off := fileOffset - s.Offset
			if int(off)+24 > len(secData) {
				return
			}

			sig := string(secData[off : off+4])
			if sig != "RSDS" {
				sb.WriteString(fmt.Sprintf("       CodeView signature: %q (not RSDS)\n", sig))
				return
			}

			// GUID: 16 bytes (4-2-2-8 format)
			guidData := secData[off+4 : off+20]
			d1 := binary.LittleEndian.Uint32(guidData[0:4])
			d2 := binary.LittleEndian.Uint16(guidData[4:6])
			d3 := binary.LittleEndian.Uint16(guidData[6:8])

			sb.WriteString(fmt.Sprintf("       GUID: %08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X\n",
				d1, d2, d3,
				guidData[8], guidData[9], guidData[10], guidData[11],
				guidData[12], guidData[13], guidData[14], guidData[15]))

			age := binary.LittleEndian.Uint32(secData[off+20:])
			sb.WriteString(fmt.Sprintf("       Age: %d\n", age))

			// PDB path (null-terminated string after age, capped at 260 chars like MAX_PATH)
			pdbStart := off + 24
			pdbEnd := pdbStart
			pdbLimit := pdbStart + 260
			if int(pdbLimit) > len(secData) {
				pdbLimit = uint32(len(secData))
			}
			for pdbEnd < pdbLimit && secData[pdbEnd] != 0 {
				pdbEnd++
			}
			if pdbEnd > pdbStart {
				pdbPath := string(secData[pdbStart:pdbEnd])
				sb.WriteString(fmt.Sprintf("       PDB: %s\n", pdbPath))

				// Show symbol server download URL hint
				guidHex := fmt.Sprintf("%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X",
					d1, d2, d3,
					guidData[8], guidData[9], guidData[10], guidData[11],
					guidData[12], guidData[13], guidData[14], guidData[15])
				// Extract just filename from PDB path
				pdbName := pdbPath
				for i := len(pdbPath) - 1; i >= 0; i-- {
					if pdbPath[i] == '\\' || pdbPath[i] == '/' {
						pdbName = pdbPath[i+1:]
						break
					}
				}
				sb.WriteString(fmt.Sprintf("       Symbol Server: %s/%s%d/%s\n",
					pdbName, guidHex, age, pdbName))
			}
			return
		}
	}
}

// decodeFileCharacteristics converts PE FileHeader.Characteristics to flag names.
func decodeFileCharacteristics(ch uint16) string {
	type chFlag struct {
		mask uint16
		name string
	}
	flags := []chFlag{
		{0x0001, "RELOCS_STRIPPED"},
		{0x0002, "EXECUTABLE_IMAGE"},
		{0x0020, "LARGE_ADDRESS_AWARE"},
		{0x0100, "32BIT_MACHINE"},
		{0x0200, "DEBUG_STRIPPED"},
		{0x1000, "SYSTEM"},
		{0x2000, "DLL"},
	}
	var parts []string
	for _, fl := range flags {
		if ch&fl.mask != 0 {
			parts = append(parts, fl.name)
		}
	}
	return strings.Join(parts, ", ")
}

// decodeDllCharacteristics shows security mitigations from OptionalHeader.DllCharacteristics.
// This is the PE equivalent of Linux's "checksec".
func decodeDllCharacteristics(ch uint16, sb *strings.Builder) {
	type mitigation struct {
		mask    uint16
		name    string
		present string // shown when flag IS set
		absent  string // shown when flag is NOT set (empty = don't show)
	}
	checks := []mitigation{
		{0x0020, "HIGH_ENTROPY_VA", "High Entropy ASLR", ""},
		{0x0040, "DYNAMIC_BASE", "ASLR", "⚠ No ASLR"},
		{0x0080, "FORCE_INTEGRITY", "Force Integrity", ""},
		{0x0100, "NX_COMPAT", "DEP/NX", "⚠ No DEP"},
		{0x0200, "NO_ISOLATION", "No Isolation", ""},
		{0x0400, "NO_SEH", "No SEH", ""},
		{0x0800, "NO_BIND", "No Bind", ""},
		{0x1000, "APPCONTAINER", "AppContainer", ""},
		{0x4000, "GUARD_CF", "Control Flow Guard", ""},
		{0x8000, "TERMINAL_SERVER_AWARE", "Terminal Server Aware", ""},
	}

	var enabled []string
	var warnings []string
	for _, c := range checks {
		if ch&c.mask != 0 {
			enabled = append(enabled, c.present)
		} else if c.absent != "" {
			warnings = append(warnings, c.absent)
		}
	}

	if len(enabled) > 0 {
		sb.WriteString(fmt.Sprintf("  Mitigations: %s\n", strings.Join(enabled, ", ")))
	}
	for _, w := range warnings {
		sb.WriteString(fmt.Sprintf("  %s\n", w))
	}
}

func peSubsystemName(ss uint16) string {
	names := map[uint16]string{
		0:  "Unknown",
		1:  "Native",
		2:  "Windows GUI",
		3:  "Windows CUI (Console)",
		5:  "OS/2 CUI",
		7:  "POSIX CUI",
		9:  "Windows CE GUI",
		10: "EFI Application",
		11: "EFI Boot Service Driver",
		12: "EFI Runtime Driver",
		13: "EFI ROM",
		14: "Xbox",
		16: "Windows Boot Application",
	}
	if name, ok := names[ss]; ok {
		return name
	}
	return fmt.Sprintf("0x%x", ss)
}

// parseDelayImports lists delay-loaded functions with their IAT slot VAs:
// code calls those slots like any import, and xref needs the slot.
func parseDelayImports(f *pe.File, sb *strings.Builder, binPath string) {
	type slot struct {
		va   uint64
		name string
	}
	byDLL := map[string][]slot{}
	total := 0
	for va, ref := range peImports(f, peImageBase(f), binPath) {
		if ref.delay {
			byDLL[ref.dll] = append(byDLL[ref.dll], slot{va, ref.display()})
			total++
		}
	}
	if total == 0 {
		return
	}
	dlls := make([]string, 0, len(byDLL))
	for dll, slots := range byDLL {
		sort.Slice(slots, func(i, j int) bool { return slots[i].va < slots[j].va })
		dlls = append(dlls, dll)
	}
	// Directory order is lost in the map; slot order is stable and close to it.
	sort.Slice(dlls, func(i, j int) bool { return byDLL[dlls[i]][0].va < byDLL[dlls[j]][0].va })

	// Large SDKs are delay-loaded by the thousand; the rest resolve by name.
	const perDLL = 30
	fmt.Fprintf(sb, "\nDelay Imports (%d DLLs, %d functions; bound on first call):\n", len(dlls), total)
	for _, dll := range dlls {
		slots := byDLL[dll]
		fmt.Fprintf(sb, "  %s (%d)\n", dll, len(slots))
		for i, s := range slots {
			if i == perDLL {
				fmt.Fprintf(sb, "    ... %d more; pass a function name as xref target_va to find its slot and callers\n", len(slots)-perDLL)
				break
			}
			fmt.Fprintf(sb, "    0x%x  %s\n", s.va, s.name)
		}
	}
}

// readPEString reads a null-terminated ASCII string at the given RVA.
func readPEString(f *pe.File, rva uint32) string {
	if rva == 0 {
		return ""
	}
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			// ReadAt, not Data(): Data() reads the whole section, and callers
			// look up one string per import (seconds on a large binary).
			buf := make([]byte, 260)
			n, _ := s.ReadAt(buf, int64(rva-s.VirtualAddress))
			buf = buf[:n]
			if end := bytes.IndexByte(buf, 0); end >= 0 {
				buf = buf[:end]
			}
			return string(buf)
		}
	}
	return ""
}

// peLoadConfig locates IMAGE_LOAD_CONFIG_DIRECTORY (DataDirectory[10]): the
// bytes of its section, its offset there and its declared size, which says
// which fields the structure has.
func peLoadConfig(f *pe.File) (secData []byte, off int, structSize uint32, is64, ok bool) {
	var loadCfgDir pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 10 {
			loadCfgDir = oh.DataDirectory[10]
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 10 {
			loadCfgDir = oh.DataDirectory[10]
		}
		is64 = true
	}
	if loadCfgDir.VirtualAddress == 0 || loadCfgDir.Size == 0 {
		return nil, 0, 0, is64, false
	}
	var sec *pe.Section
	for _, s := range f.Sections {
		if loadCfgDir.VirtualAddress >= s.VirtualAddress &&
			loadCfgDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			sec = s
			break
		}
	}
	if sec == nil {
		return nil, 0, 0, is64, false
	}
	secData, err := sec.Data()
	if err != nil {
		return nil, 0, 0, is64, false
	}
	off = int(loadCfgDir.VirtualAddress - sec.VirtualAddress)
	if off+4 > len(secData) {
		return nil, 0, 0, is64, false
	}
	return secData, off, binary.LittleEndian.Uint32(secData[off:]), is64, true
}

// peGuardDispatchSlot is the VA of the Control Flow Guard dispatch pointer
// (GuardCFDispatchFunctionPointer): call [slot] jumps to the target in RAX.
// 0 when the image has none.
func peGuardDispatchSlot(f *pe.File) uint64 {
	data, off, size, is64, ok := peLoadConfig(f)
	if !ok {
		return 0
	}
	if is64 {
		if size >= 0x80 && off+0x80 <= len(data) {
			return binary.LittleEndian.Uint64(data[off+0x78:])
		}
		return 0
	}
	if size >= 0x50 && off+0x50 <= len(data) {
		return uint64(binary.LittleEndian.Uint32(data[off+0x4C:]))
	}
	return 0
}

// parseLoadConfig extracts IMAGE_LOAD_CONFIG_DIRECTORY (DataDirectory[10]).
// Shows security cookie, SafeSEH handler count, and Control Flow Guard status.
func parseLoadConfig(f *pe.File, sb *strings.Builder) {
	secData, off, structSize, is64, ok := peLoadConfig(f)
	if !ok {
		return
	}

	sb.WriteString(fmt.Sprintf("\nLoad Config (size: %d bytes):\n", structSize))

	if is64 {
		parseLoadConfig64(secData, off, structSize, sb)
	} else {
		parseLoadConfig32(secData, off, structSize, sb)
	}
}

func parseLoadConfig64(data []byte, off int, size uint32, sb *strings.Builder) {
	// IMAGE_LOAD_CONFIG_DIRECTORY64 key offsets:
	// 0x58: SecurityCookie (8 bytes)
	// 0x60: SEHandlerTable (8 bytes)
	// 0x68: SEHandlerCount (8 bytes)
	// 0x70: GuardCFCheckFunctionPointer (8 bytes)
	// 0x80: GuardCFFunctionTable (8 bytes)
	// 0x88: GuardCFFunctionCount (8 bytes)
	// 0x90: GuardFlags (4 bytes)

	if size >= 0x60 && off+0x60 <= len(data) {
		cookie := binary.LittleEndian.Uint64(data[off+0x58:])
		if cookie != 0 {
			sb.WriteString(fmt.Sprintf("  Security Cookie: 0x%x\n", cookie))
		}
	}

	if size >= 0x70 && off+0x70 <= len(data) {
		seCount := binary.LittleEndian.Uint64(data[off+0x68:])
		if seCount > 0 {
			sb.WriteString(fmt.Sprintf("  SafeSEH Handlers: %d\n", seCount))
		}
	}

	if size >= 0x94 && off+0x94 <= len(data) {
		cfgTable := binary.LittleEndian.Uint64(data[off+0x80:])
		cfgCount := binary.LittleEndian.Uint64(data[off+0x88:])
		guardFlags := binary.LittleEndian.Uint32(data[off+0x90:])

		if cfgCount > 0 || cfgTable != 0 {
			sb.WriteString(fmt.Sprintf("  CFG Function Table: 0x%x (%d functions)\n", cfgTable, cfgCount))
			sb.WriteString(fmt.Sprintf("  Guard Flags: 0x%x", guardFlags))
			if flags := decodeGuardFlags(guardFlags); flags != "" {
				sb.WriteString(fmt.Sprintf(" [%s]", flags))
			}
			sb.WriteString("\n")
		}
	}
}

func parseLoadConfig32(data []byte, off int, size uint32, sb *strings.Builder) {
	// IMAGE_LOAD_CONFIG_DIRECTORY32 key offsets:
	// 0x3C: SecurityCookie (4 bytes)
	// 0x40: SEHandlerTable (4 bytes)
	// 0x44: SEHandlerCount (4 bytes)
	// 0x48: GuardCFCheckFunctionPointer (4 bytes)
	// 0x50: GuardCFFunctionTable (4 bytes)
	// 0x54: GuardCFFunctionCount (4 bytes)
	// 0x58: GuardFlags (4 bytes)

	if size >= 0x40 && off+0x40 <= len(data) {
		cookie := binary.LittleEndian.Uint32(data[off+0x3C:])
		if cookie != 0 {
			sb.WriteString(fmt.Sprintf("  Security Cookie: 0x%x\n", cookie))
		}
	}

	if size >= 0x48 && off+0x48 <= len(data) {
		seCount := binary.LittleEndian.Uint32(data[off+0x44:])
		if seCount > 0 {
			sb.WriteString(fmt.Sprintf("  SafeSEH Handlers: %d\n", seCount))
		}
	}

	if size >= 0x5C && off+0x5C <= len(data) {
		cfgTable := binary.LittleEndian.Uint32(data[off+0x50:])
		cfgCount := binary.LittleEndian.Uint32(data[off+0x54:])
		guardFlags := binary.LittleEndian.Uint32(data[off+0x58:])

		if cfgCount > 0 || cfgTable != 0 {
			sb.WriteString(fmt.Sprintf("  CFG Function Table: 0x%x (%d functions)\n", cfgTable, cfgCount))
			sb.WriteString(fmt.Sprintf("  Guard Flags: 0x%x", guardFlags))
			if flags := decodeGuardFlags(guardFlags); flags != "" {
				sb.WriteString(fmt.Sprintf(" [%s]", flags))
			}
			sb.WriteString("\n")
		}
	}
}

func decodeGuardFlags(flags uint32) string {
	type gflag struct {
		mask uint32
		name string
	}
	checks := []gflag{
		{0x00000100, "CF_INSTRUMENTED"},
		{0x00000200, "CFW_INSTRUMENTED"},
		{0x00000400, "CF_FUNCTION_TABLE_PRESENT"},
		{0x00000800, "SECURITY_COOKIE_UNUSED"},
		{0x00001000, "PROTECT_DELAYLOAD_IAT"},
		{0x00002000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"},
		{0x00004000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"},
		{0x00008000, "CF_ENABLE_EXPORT_SUPPRESSION"},
		{0x00010000, "CF_LONGJUMP_TABLE_PRESENT"},
		{0x00020000, "RF_INSTRUMENTED"},
		{0x00040000, "RF_ENABLE"},
		{0x00080000, "RF_STRICT"},
	}
	var parts []string
	for _, g := range checks {
		if flags&g.mask != 0 {
			parts = append(parts, g.name)
		}
	}
	return strings.Join(parts, ", ")
}

// parseHexAddr parses a hex string (with or without 0x prefix) to uint64.
func parseHexAddr(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if s == "" {
		return 0, fmt.Errorf("empty address")
	}
	return strconv.ParseUint(s, 16, 64)
}

// fileOffsetToRVA converts a file offset to an RVA using section headers.
// Returns 0 and false if the offset is not within any section.
func fileOffsetToRVA(f *pe.File, fileOff uint32) (uint32, bool) {
	for _, s := range f.Sections {
		secStart := s.Offset
		secEnd := s.Offset + s.Size
		if fileOff >= secStart && fileOff < secEnd {
			return s.VirtualAddress + (fileOff - secStart), true
		}
	}
	return 0, false
}

// parseImportsWithIAT parses the Import Directory to show per-function IAT slot VAs.
// IAT VAs are what FF 15/25 [rip+disp32] instructions reference, making them
// essential for xref cross-referencing.
func parseImportsWithIAT(f *pe.File, imageBase uint64, sb *strings.Builder, resultOffset, maxResults, maxOutputChars int, binPath string, v *analysisView) {
	// opPEInfo is also exercised directly by package tests, so retain safe
	// defaults even when the MCP handler's normalization was bypassed.
	if maxResults <= 0 {
		maxResults = defaultPEImportResults
	}
	if maxOutputChars <= 0 {
		maxOutputChars = defaultAnalyzeOutputChars
	}
	var importDir pe.DataDirectory
	var is64 bool
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 1 {
			importDir = oh.DataDirectory[1]
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 1 {
			importDir = oh.DataDirectory[1]
		}
		is64 = true
	}

	if importDir.VirtualAddress == 0 || importDir.Size == 0 {
		// Fallback to Go's ImportedSymbols (no IAT info)
		imports, err := f.ImportedSymbols()
		if err == nil && len(imports) > 0 {
			start := resultOffset
			if start > len(imports) {
				start = len(imports)
			}
			usedChars := utf8.RuneCountInString(sb.String())
			header := fmt.Sprintf("\nImports (%d functions, no IAT info; offset:%d, max:%d):\n", len(imports), start, maxResults)
			common.AppendWithinRuneBudget(sb, &usedChars, header, maxOutputChars)
			shown := 0
			for _, sym := range imports[start:] {
				if shown >= maxResults {
					break
				}
				line, _ := common.TruncateRunes(fmt.Sprintf("  %s\n", sym), min(maxOutputChars/2, 10000), "…\n")
				if !common.AppendWithinRuneBudget(sb, &usedChars, line, maxOutputChars) {
					break
				}
				shown++
			}
			if start+shown < len(imports) {
				fmt.Fprintf(sb, "\n[More imports available; retry pe_info with result_offset=%d.]\n", start+shown)
			}
		}
		return
	}

	// Find section containing import directory
	var sec *pe.Section
	for _, s := range f.Sections {
		if importDir.VirtualAddress >= s.VirtualAddress &&
			importDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			sec = s
			break
		}
	}
	if sec == nil {
		return
	}

	secData, err := sec.Data()
	if err != nil {
		return
	}

	dirOff := importDir.VirtualAddress - sec.VirtualAddress

	// Parse IMAGE_IMPORT_DESCRIPTOR entries (20 bytes each, null-terminated)
	type importDLL struct {
		name     string
		iatRVA   uint32 // FirstThunk RVA (IAT base for this DLL)
		thunkRVA uint32 // OriginalFirstThunk RVA (for name lookup)
	}

	var dlls []importDLL
	for i := 0; i < 500; i++ { // safety limit
		off := int(dirOff) + i*20
		if off+20 > len(secData) {
			break
		}

		origThunk := binary.LittleEndian.Uint32(secData[off:])
		nameRVA := binary.LittleEndian.Uint32(secData[off+12:])
		firstThunk := binary.LittleEndian.Uint32(secData[off+16:])

		// All-zero entry terminates
		if origThunk == 0 && nameRVA == 0 && firstThunk == 0 {
			break
		}

		dllName := readPEString(f, nameRVA)
		if dllName == "" {
			dllName = fmt.Sprintf("(RVA: 0x%x)", nameRVA)
		}

		// Prefer OriginalFirstThunk for name lookup (FirstThunk may be overwritten at load time)
		lookupThunk := origThunk
		if lookupThunk == 0 {
			lookupThunk = firstThunk
		}

		dlls = append(dlls, importDLL{name: dllName, iatRVA: firstThunk, thunkRVA: lookupThunk})
	}

	ptrSize := uint32(4)
	if is64 {
		ptrSize = 8
	}

	usedChars := utf8.RuneCountInString(sb.String())
	common.AppendWithinRuneBudget(sb, &usedChars, fmt.Sprintf("\nImports (%d DLLs; offset:%d, max:%d):\n", len(dlls), resultOffset, maxResults), maxOutputChars)
	seen := 0
	shown := 0
	hasMore := false

	for _, dll := range dlls {
		// Read thunk array to resolve function names
		var thunkData []byte
		for _, s := range f.Sections {
			if dll.thunkRVA >= s.VirtualAddress &&
				dll.thunkRVA < s.VirtualAddress+s.VirtualSize {
				sd, err := s.Data()
				if err != nil {
					break
				}
				off := dll.thunkRVA - s.VirtualAddress
				thunkData = sd[off:]
				break
			}
		}

		// Parse each thunk entry to get function name + IAT slot VA
		type iatEntry struct {
			va   uint64
			name string
		}
		var entries []iatEntry
		iatSlotRVA := dll.iatRVA
		for j := 0; len(thunkData) >= int(ptrSize) && j < 2000; j++ {
			var thunkVal uint64
			if is64 {
				thunkVal = binary.LittleEndian.Uint64(thunkData[:8])
			} else {
				thunkVal = uint64(binary.LittleEndian.Uint32(thunkData[:4]))
			}
			if thunkVal == 0 {
				break
			}

			var funcName string
			ordinalFlag := uint64(1) << 63
			if !is64 {
				ordinalFlag = uint64(1) << 31
			}
			if thunkVal&ordinalFlag != 0 {
				funcName = fmt.Sprintf("Ordinal_%d", thunkVal&0xFFFF)
				if n := importOrdinalName(binPath, f.FileHeader.Machine, dll.name, uint32(thunkVal&0xFFFF)); n != "" {
					funcName = fmt.Sprintf("%s (ordinal %d)", n, thunkVal&0xFFFF)
				}
			} else {
				// IMAGE_IMPORT_BY_NAME: 2-byte hint + name string
				nameRVA := uint32(thunkVal)
				if nameStr := readPEString(f, nameRVA+2); nameStr != "" {
					funcName = nameStr
				} else {
					funcName = fmt.Sprintf("(RVA: 0x%x)", nameRVA)
				}
			}

			entries = append(entries, iatEntry{
				va:   imageBase + uint64(iatSlotRVA),
				name: funcName,
			})
			thunkData = thunkData[ptrSize:]
			iatSlotRVA += ptrSize
		}

		dllHeaderWritten := false
		for _, e := range entries {
			if seen < resultOffset {
				seen++
				continue
			}
			if shown >= maxResults {
				hasMore = true
				break
			}
			if v != nil {
				row := resultRow{"kind": "import", "library": dll.name}
				v.address(row, "", e.va)
				v.addText(row, "name", e.name)
				if v.err != nil {
					return
				}
				shown++
				seen++
				continue
			}
			line, _ := common.TruncateRunes(fmt.Sprintf("    0x%x  %s\n", e.va, e.name), min(maxOutputChars/2, 10000), "…\n")
			fragment := line
			if !dllHeaderWritten {
				fragment = fmt.Sprintf("  %s (%d):\n", dll.name, len(entries)) + line
			}
			if !common.AppendWithinRuneBudget(sb, &usedChars, fragment, maxOutputChars) {
				hasMore = true
				break
			}
			dllHeaderWritten = true
			seen++
			shown++
		}
		if hasMore {
			break
		}
	}
	if hasMore {
		fmt.Fprintf(sb, "\n[More imports available; retry pe_info with result_offset=%d.]\n", resultOffset+shown)
	}
}

// peSymbolMap builds a map of VA -> symbol name from imports (IAT slots) and exports.
// Used by disassembler for inline annotations (e.g. "call [rip+0x1234] ; CreateFileW").
// importRef is one imported function: the DLL it comes from and its name,
// or its ordinal when imported by ordinal (name empty).
type importRef struct {
	dll     string
	name    string
	ordinal uint32
	delay   bool // imported through the delay-load directory
}

func (r importRef) display() string {
	if r.name != "" {
		return r.name
	}
	return fmt.Sprintf("Ordinal_%d", r.ordinal)
}

// peImports maps each IAT slot VA to the function imported into it, from the
// import directory and the delay-load directory (both are called the same
// way). With binPath, an import by ordinal is named from its DLL's exports.
func peImports(f *pe.File, imageBase uint64, binPath string) map[uint64]importRef {
	secCache := map[*pe.Section][]byte{}
	out := make(map[uint64]importRef)

	is64 := false
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader64); ok {
		is64 = true
	}
	ptrSize := uint32(4)
	ordFlag := uint64(1) << 31
	if is64 {
		ptrSize = 8
		ordFlag = uint64(1) << 63
	}

	// at returns the file bytes from rva to the end of its section (section
	// data cached: one read per section, not per imported DLL).
	at := func(rva uint32) []byte {
		for _, s := range f.Sections {
			if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
				sd, ok := secCache[s]
				if !ok {
					sd, _ = s.Data()
					secCache[s] = sd
				}
				if off := rva - s.VirtualAddress; int(off) < len(sd) {
					return sd[off:]
				}
				return nil
			}
		}
		return nil
	}
	dataDir := func(index int) []byte {
		var dirs []pe.DataDirectory
		switch oh := f.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			dirs = oh.DataDirectory[:]
		case *pe.OptionalHeader64:
			dirs = oh.DataDirectory[:]
		}
		if index >= len(dirs) || dirs[index].VirtualAddress == 0 || dirs[index].Size == 0 {
			return nil
		}
		return at(dirs[index].VirtualAddress)
	}
	// walk assigns the names in the lookup table to the slots from iatRVA on;
	// rebase turns name pointers stored as VAs into RVAs.
	walk := func(dll string, lookupRVA, iatRVA, rebase uint32, delay bool) {
		thunkData := at(lookupRVA)
		for j := 0; len(thunkData) >= int(ptrSize) && j < 2000; j++ {
			var tv uint64
			if is64 {
				tv = binary.LittleEndian.Uint64(thunkData[:8])
			} else {
				tv = uint64(binary.LittleEndian.Uint32(thunkData[:4]))
			}
			if tv == 0 {
				break
			}
			ref := importRef{dll: dll, delay: delay}
			if tv&ordFlag != 0 {
				ref.ordinal = uint32(tv & 0xFFFF)
				ref.name = importOrdinalName(binPath, f.FileHeader.Machine, dll, ref.ordinal)
			} else {
				ref.name = readPEString(f, uint32(tv)-rebase+2)
			}
			if ref.name != "" || ref.ordinal != 0 {
				out[imageBase+uint64(iatRVA)] = ref
			}
			thunkData = thunkData[ptrSize:]
			iatRVA += ptrSize
		}
	}

	// Import directory: IMAGE_IMPORT_DESCRIPTOR, 20 bytes each.
	if dir := dataDir(1); dir != nil {
		for i := 0; i < 500 && (i+1)*20 <= len(dir); i++ {
			d := dir[i*20:]
			origThunk := binary.LittleEndian.Uint32(d)
			nameRVA := binary.LittleEndian.Uint32(d[12:])
			firstThunk := binary.LittleEndian.Uint32(d[16:])
			if origThunk == 0 && nameRVA == 0 && firstThunk == 0 {
				break
			}
			lookupThunk := origThunk
			if lookupThunk == 0 {
				lookupThunk = firstThunk
			}
			walk(readPEString(f, nameRVA), lookupThunk, firstThunk, 0, false)
		}
	}

	// Delay-load directory: ImgDelayDescr, 32 bytes each. Only its name table
	// names the functions; the IAT holds delay-load thunk pointers until use.
	if dir := dataDir(13); dir != nil {
		for i := 0; i < 500 && (i+1)*32 <= len(dir); i++ {
			d := dir[i*32:]
			attrs := binary.LittleEndian.Uint32(d)
			nameRVA := binary.LittleEndian.Uint32(d[4:])
			iat := binary.LittleEndian.Uint32(d[12:])
			nameTable := binary.LittleEndian.Uint32(d[16:])
			if nameRVA == 0 && iat == 0 {
				break
			}
			// Without dlattrRva (linkers before VC7, 32-bit only) every
			// field is a VA.
			rebase := uint32(0)
			if attrs&1 == 0 {
				rebase = uint32(imageBase)
			}
			if nameTable == 0 || iat == 0 {
				continue
			}
			walk(readPEString(f, nameRVA-rebase), nameTable-rebase, iat-rebase, rebase, true)
		}
	}
	return out
}

func peSymbolMap(f *pe.File, imageBase uint64, binPath string) map[uint64]string {
	syms := make(map[uint64]string)
	// Imports: map IAT slot VA -> function name
	for va, ref := range peImports(f, imageBase, binPath) {
		syms[va] = ref.display()
	}

	// Exports: map function VA -> name. Skip forwarders (their RVA is a string in
	// the export dir, not a local code address). Ordinal-only exports map to
	// "Ordinal_<n>" so disassembly annotation still labels them.
	exports := parseExports(f)
	for _, exp := range exports {
		if exp.forwarder {
			continue
		}
		va := imageBase + uint64(exp.rva)
		syms[va] = exp.displayName()
	}

	return syms
}

// vaResolved holds the result of resolving a VA parameter to a file offset.
// Shared by disassemble, hexdump, and any offset-based operation that accepts VA input.
// Operations with complex VA handling (e.g. function_at with .pdata traversal and
// neighbor suggestions) do their own parsing instead.
type vaResolved struct {
	FileOffset  int64    // file offset corresponding to the VA
	DisplayBase uint64   // for address display: addr = displayBase + fileOffset + pos
	RVA         uint32   // RVA = VA - ImageBase
	ImageBase   uint64   // PE ImageBase
	PEFile      *pe.File // caller must defer Close()
}

// resolveVA converts a VA string to a file offset using PE headers.
// Returns a vaResolved with the PE file kept open (caller must close PEFile).
// Validates: hex parse, PE format, imageBase bounds, RVA 4GB limit, section mapping.
func resolveVA(filePath, vaStr string) (*vaResolved, error) {
	va, err := parseHexAddr(vaStr)
	if err != nil {
		return nil, fmt.Errorf("invalid va: %s", vaStr)
	}

	f, err := pe.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("va parameter requires a PE file: %w", err)
	}

	imageBase := peImageBase(f)
	if va < imageBase {
		f.Close()
		return nil, fmt.Errorf("va 0x%x is below image base 0x%x", va, imageBase)
	}
	if va-imageBase > 0xFFFFFFFF {
		f.Close()
		return nil, fmt.Errorf("va 0x%x is too far from image base 0x%x (RVA exceeds 4GB)", va, imageBase)
	}

	rva := uint32(va - imageBase)
	fileOff, _, err := rvaToFileOffset(f, rva)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("va 0x%x: %w. Try using offset parameter instead", va, err)
	}

	// displayBase: maps file offset 0 to the correct VA range
	// so that displayBase + fileOffset = VA
	displayBase := va - uint64(fileOff)

	return &vaResolved{
		FileOffset:  int64(fileOff),
		DisplayBase: displayBase,
		RVA:         rva,
		ImageBase:   imageBase,
		PEFile:      f,
	}, nil
}

// peImageBase extracts ImageBase from PE OptionalHeader (32 or 64-bit).
func peImageBase(f *pe.File) uint64 {
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		return uint64(oh.ImageBase)
	case *pe.OptionalHeader64:
		return oh.ImageBase
	}
	return 0
}
