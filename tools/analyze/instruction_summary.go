package analyze

import (
	"fmt"
	"iter"
	"math/bits"
	"slices"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

type FunctionSummary struct {
	Show             string `json:"show,omitempty" jsonschema:"Up to 8 comma-separated mnemonics to list per function, e.g. CALL,CMP. Omit for addresses and sizes."`
	Limit            int    `json:"limit,omitempty" jsonschema:"Examples per mnemonic per function, default 4, max 16."`
	AllDisplacements bool   `json:"all_displacements,omitempty" jsonschema:"Require every displacement in the same function, across matching instructions."`
	EntryRVAs        string `json:"entry_rvas,omitempty" jsonschema:"Function starts in up to 16 hex RVA intervals, e.g. 1000-2000,3000-4000 (ends excluded)."`
	MaxBytes         int    `json:"max_bytes,omitempty" jsonschema:"Maximum function size in bytes, including split fragments."`
}

type summaryFilter struct {
	FunctionSummary
	show    []string
	entries [][2]uint64
}

func parseSummaryFilter(input AnalyzeInput, spec instructionSearchSpec) (*summaryFilter, error) {
	f := &summaryFilter{FunctionSummary: *input.FunctionSummary}
	if input.TraceValues != nil && *input.TraceValues || input.TraceScope != "" || spec.callTarget != "" || spec.findings != "all" {
		return nil, fmt.Errorf("function_summary uses direct matches only; omit tracing, call_target and findings")
	}
	if f.AllDisplacements && len(spec.displacements) == 0 {
		return nil, fmt.Errorf("all_displacements requires displacement")
	}
	if f.Limit < 0 || f.Limit > 16 || f.MaxBytes < 0 {
		return nil, fmt.Errorf("function_summary requires limit 1-16 and non-negative max_bytes")
	}
	if f.Limit == 0 {
		f.Limit = 4
	}
	if f.Show != "" {
		for raw := range strings.SplitSeq(f.Show, ",") {
			op := strings.ToUpper(strings.TrimSpace(raw))
			if len(f.show) >= 8 || op == "" || len(op) > 32 || slices.Contains(f.show, op) {
				return nil, fmt.Errorf("show expects up to 8 distinct mnemonics, e.g. CALL,CMP")
			}
			f.show = append(f.show, op)
		}
	}
	if f.EntryRVAs != "" {
		for span := range strings.SplitSeq(f.EntryRVAs, ",") {
			start, end, _ := strings.Cut(span, "-")
			lo, err1 := parseHexAddr(start)
			hi, err2 := parseHexAddr(end)
			if err1 != nil || err2 != nil || lo >= hi || hi > 1<<32 || len(f.entries) >= 16 {
				return nil, fmt.Errorf("entry_rvas expects up to 16 start-end hex RVA intervals (end exclusive)")
			}
			f.entries = append(f.entries, [2]uint64{lo, hi})
		}
	}
	return f, nil
}

func (f *summaryFilter) accepts(entry uint32) bool {
	for _, span := range f.entries {
		if uint64(entry) >= span[0] && uint64(entry) < span[1] {
			return true
		}
	}
	return len(f.entries) == 0
}

// The cached reachability bitmap already excludes skipped data and instruction interiors.
func (b *rvaBits) functionInstructions(fn funcRange, fragments []funcRange, mode int) iter.Seq2[uint32, x86asm.Inst] {
	return func(yield func(uint32, x86asm.Inst) bool) {
		walk := func(r funcRange) bool {
			i, lo := b.locate(r.begin)
			if i < 0 || r.end <= r.begin {
				return true
			}
			s := b.secs[i]
			hi := min(uint64(r.end-s.rva), uint64(len(s.data)))
			for j := lo / 64; uint64(j*64) < hi; j++ {
				word := b.bits[i][j]
				if j == lo/64 {
					word &= ^uint64(0) << (lo % 64)
				}
				for ; word != 0; word &= word - 1 {
					off := j*64 + bits.TrailingZeros64(word)
					if uint64(off) >= hi {
						return true
					}
					inst, err := x86asm.Decode(s.data[off:hi], mode)
					if err == nil && !yield(s.rva+uint32(off), inst) {
						return false
					}
				}
			}
			return true
		}
		if !walk(fn) {
			return
		}
		for _, frag := range fragments {
			if !walk(frag) {
				return
			}
		}
	}
}

func (f *summaryFilter) render(input AnalyzeInput, spec instructionSearchSpec, search *searchBinary) string {
	bin := search.bin
	_, frags := functionStarts(bin)
	mode := 32
	if bin.is64 {
		mode = 64
	}
	type hit struct {
		fn    funcRange
		size  uint64
		first uint32
	}
	var hits []hit
	for _, fn := range bin.funcTable {
		if fn.owner != 0 || fn.end <= fn.begin || !f.accepts(fn.begin) || (input.selection != nil && !input.selection[bin.imageBase+uint64(fn.begin)]) {
			continue
		}
		size := uint64(fn.end - fn.begin)
		for _, frag := range frags[fn.begin] {
			if frag.end > frag.begin {
				size += uint64(frag.end - frag.begin)
			}
		}
		if f.MaxBytes > 0 && size > uint64(f.MaxBytes) {
			continue
		}
		var missing uint32
		if f.AllDisplacements {
			missing = 1<<len(spec.displacements) - 1
		}
		var first uint32
		found := false
		for rva, inst := range search.reachable.functionInstructions(fn, frags[fn.begin], mode) {
			if !instructionMatches(inst, spec) {
				continue
			}
			if !found {
				first, found = rva, true
			}
			for todo := missing; todo != 0; todo &= todo - 1 {
				i := bits.TrailingZeros32(todo)
				one := spec
				one.displacements = spec.displacements[i : i+1]
				if instructionMatches(inst, one) {
					missing &^= 1 << i
				}
			}
			if missing == 0 {
				hits = append(hits, hit{fn, size, first})
				break
			}
		}
	}
	heading := "Functions with reached instructions: " + formatInstructionFilter(spec)
	if f.AllDisplacements {
		heading += " (all offsets)"
	}
	capacity := input.MaxOutputChars
	if capacity <= 0 {
		capacity = defaultAnalyzeOutputChars
	}
	return instructionSearchPage(input, capacity, heading, len(hits), search.complete, "functions", slices.Values(hits), func(h hit) string {
		entry := h.fn.begin
		va := bin.imageBase + uint64(entry)
		var rec resultRow
		var examples []resultRow
		if v := input.view; v != nil {
			rec = resultRow{"kind": "function", "size": h.size, "name": bin.symbols[va]}
			v.address(rec, "", va)
			v.address(rec, "first_", bin.imageBase+uint64(h.first))
		}
		var out strings.Builder
		fmt.Fprintf(&out, "  %#x", va)
		if name := bin.symbols[va]; name != "" {
			fmt.Fprintf(&out, " %s", name)
		}
		fmt.Fprintf(&out, " (rva=%#x bytes=%d first=%#x)", entry, h.size, bin.imageBase+uint64(h.first))
		if len(f.show) > 0 {
			counts := make([]int, len(f.show))
			for rva, inst := range search.reachable.functionInstructions(h.fn, frags[entry], mode) {
				if i := slices.Index(f.show, inst.Op.String()); i >= 0 {
					counts[i]++
					if counts[i] <= f.Limit {
						pc := bin.imageBase + uint64(rva)
						line := x86asm.IntelSyntax(inst, pc, nil)
						if v := input.view; v != nil {
							item := resultRow{}
							v.address(item, "", pc)
							instructionFields(item, line)
							examples = append(examples, item)
						} else {
							fmt.Fprintf(&out, " | %#x: %s", pc, line)
						}
					}
				}
			}
			if rec != nil {
				totals := map[string]int{}
				for i, n := range counts {
					totals[f.show[i]] = n
				}
				rec["counts"] = totals
				if examples != nil {
					rec["instructions"] = examples
				}
			}
			for i, n := range counts {
				if n > f.Limit {
					fmt.Fprintf(&out, " | +%d %s", n-f.Limit, f.show[i])
				}
			}
		}
		if rec != nil {
			input.view.add(rec)
			return ""
		}
		return out.String()
	})
}
