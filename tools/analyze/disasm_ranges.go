package analyze

import (
	"context"
	"debug/pe"
	"fmt"
	"os"
	"regexp"
	"strings"

	"agent-tool/common"
)

type DisasmRange struct {
	Offset  *int64 `json:"offset,omitempty" jsonschema:"Raw file offset in bytes."`
	VA      string `json:"va,omitempty" jsonschema:"PE virtual address (hex)."`
	RVA     string `json:"rva,omitempty" jsonschema:"PE relative address (hex). Output uses RVAs."`
	Length  int    `json:"length" jsonschema:"Bytes to decode from the start address."`
	Include string `json:"include,omitempty" jsonschema:"Case-insensitive regex on Intel instruction text."`
	Exclude string `json:"exclude,omitempty" jsonschema:"Regex to omit, including from context."`
	Before  int    `json:"before,omitempty" jsonschema:"Preceding lines per match (0-8)."`
}

type rangeLine struct {
	addr uint64
	raw  []byte
	text string
}

type rangeListing struct {
	ctx                  context.Context
	include, exclude     *regexp.Regexp
	before, limit, shown int
	pending              []rangeLine
	truncated            bool
	next                 uint64
}

func (l *rangeListing) add(sb *strings.Builder, addr uint64, raw []byte, text string, showBytes bool) {
	excluded := l.exclude != nil && l.exclude.MatchString(text)
	if excluded || (l.include != nil && !l.include.MatchString(text)) {
		if l.before > 0 {
			if len(l.pending) == l.before {
				l.pending = l.pending[:copy(l.pending, l.pending[1:])]
			}
			if excluded {
				text = ""
			}
			l.pending = append(l.pending, rangeLine{addr, raw, text})
		}
		return
	}
	if l.shown >= l.limit {
		l.truncated, l.next = true, addr
		return
	}
	// Excluded lines consume a context position but never a row.
	start := len(l.pending)
	for left := l.limit - l.shown - 1; start > 0 && left > 0; {
		start--
		if l.pending[start].text != "" {
			left--
		}
	}
	for _, line := range l.pending[start:] {
		if line.text == "" {
			continue
		}
		disasmLine(sb, line.addr, line.raw, line.text, showBytes && line.raw != nil)
		l.shown++
	}
	l.pending = l.pending[:0]
	disasmLine(sb, addr, raw, text, showBytes && raw != nil)
	l.shown++
}

func rangePattern(s string) (*regexp.Regexp, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) > 256 {
		return nil, fmt.Errorf("regex exceeds 256 bytes")
	}
	return regexp.Compile("(?i)" + s)
}

func disassembleRanges(ctx context.Context, input AnalyzeInput) (string, error) {
	if len(input.Ranges) < 1 || len(input.Ranges) > 16 {
		return "", fmt.Errorf("disassemble requires 1-16 ranges")
	}
	if input.Offset != 0 || input.VA != "" || input.RVA != "" || input.Length != 0 || common.FlexBool(input.StopAtRet) {
		return "", fmt.Errorf("set the start and length inside each range; omit stop_at_ret")
	}
	if input.Arch != "" && !strings.EqualFold(input.Arch, "x86") {
		return "", fmt.Errorf("ranges supports x86 only")
	}
	if input.Mode != 0 && input.Mode != 16 && input.Mode != 32 && input.Mode != 64 {
		return "", fmt.Errorf("invalid x86 mode %d", input.Mode)
	}
	limit := input.Count
	if limit <= 0 {
		limit = defaultDisasmCount
	}
	f, err := os.Open(input.FilePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var image *pe.File
	var blocks []disassemblyBlock
	budget := 1 << 20
	for i, r := range input.Ranges {
		if r.Length < 1 || r.Length > budget || r.Before < 0 || r.Before > 8 {
			return "", fmt.Errorf("ranges[%d]: positive length required (1 MiB total), before must be 0-8", i)
		}
		budget -= r.Length
		if r.Offset == nil && r.VA == "" && r.RVA == "" {
			return "", fmt.Errorf("ranges[%d]: specify offset, va or rva", i)
		}
		if r.Offset == nil && image == nil {
			image, err = pe.NewFile(f)
			if err != nil {
				return "", fmt.Errorf("ranges[%d]: use offset for non-PE files: %w", i, err)
			}
			defer image.Close()
		}
		off, addr, mode, err := r.resolve(input, image)
		if err != nil {
			return "", fmt.Errorf("ranges[%d]: %w", i, err)
		}
		l := rangeListing{ctx: ctx, before: r.Before, limit: min(limit, maxDisasmCount)}
		l.include, err = rangePattern(r.Include)
		if err != nil {
			return "", fmt.Errorf("ranges[%d].include: %w", i, err)
		}
		l.exclude, err = rangePattern(r.Exclude)
		if err != nil {
			return "", fmt.Errorf("ranges[%d].exclude: %w", i, err)
		}
		data := make([]byte, r.Length)
		if _, err = f.ReadAt(data, off); err != nil {
			return "", fmt.Errorf("ranges[%d]: cannot read %d bytes at offset %d: %w", i, r.Length, off, err)
		}
		text, _, err := disasmX86Run(data, addr, 0, len(data), mode, disasmOpts{listing: &l, showBytes: common.FlexBool(input.ShowBytes)})
		if err != nil {
			return "", err
		}
		var out strings.Builder
		fmt.Fprintf(&out, "ranges[%d] %#x +%d bytes, %d rows\n", i, addr, r.Length, l.shown)
		out.WriteString(text)
		if l.truncated {
			delta := l.next - addr
			if r.Offset != nil {
				fmt.Fprintf(&out, "** count limit; next offset %d, %d bytes left **\n", off+int64(delta), r.Length-int(delta))
			} else {
				fmt.Fprintf(&out, "** count limit; next match %#x, %d bytes left **\n", l.next, r.Length-int(delta))
			}
		}
		block := disassemblyBlock{text: strings.TrimSuffix(out.String(), "\n")}
		if r.RVA != "" {
			block.base = peImageBase(image)
		}
		blocks = append(blocks, block)
	}
	return renderDisassemblyBlocks(ctx, input, blocks)
}

func (r DisasmRange) resolve(input AnalyzeInput, image *pe.File) (int64, uint64, int, error) {
	if r.Offset != nil {
		if *r.Offset < 0 || r.VA != "" || r.RVA != "" {
			return 0, 0, 0, fmt.Errorf("use a non-negative offset alone")
		}
		var base uint64
		var err error
		if input.BaseAddr != "" {
			base, err = parseHexAddr(input.BaseAddr)
		}
		if err != nil || ^uint64(0)-base < uint64(*r.Offset)+uint64(r.Length) {
			return 0, 0, 0, fmt.Errorf("invalid base_addr or address overflow")
		}
		mode := input.Mode
		if mode == 0 {
			mode = 64
		}
		return *r.Offset, base + uint64(*r.Offset), mode, nil
	}
	if (r.VA == "") == (r.RVA == "") || input.BaseAddr != "" {
		return 0, 0, 0, fmt.Errorf("use one of offset, va or rva; base_addr requires offset")
	}
	mode := 64
	switch image.Machine {
	case pe.IMAGE_FILE_MACHINE_I386:
		mode = 32
	case pe.IMAGE_FILE_MACHINE_AMD64:
	default:
		return 0, 0, 0, fmt.Errorf("expected an x86/x64 PE")
	}
	if input.Mode != 0 && input.Mode != mode {
		return 0, 0, 0, fmt.Errorf("mode conflicts with PE header")
	}
	addr, err := parseHexAddr(r.VA + r.RVA)
	rva := addr
	if r.VA != "" {
		rva -= peImageBase(image)
	}
	if err != nil || rva > 0xffffffff || uint64(r.Length) > 1<<32-rva || ^uint64(0)-peImageBase(image) < rva+uint64(r.Length) {
		return 0, 0, 0, fmt.Errorf("invalid PE address or length")
	}
	for _, s := range image.Sections {
		delta := rva - uint64(s.VirtualAddress)
		if delta < uint64(s.Size) && delta+uint64(r.Length) <= uint64(s.Size) && s.Offset != 0 {
			return int64(s.Offset) + int64(delta), addr, mode, nil
		}
	}
	return 0, 0, 0, fmt.Errorf("range must fit in one file-backed PE section")
}
