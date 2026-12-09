package analyze

// ret_search: short instruction sequences ending in ret, ret N, an indirect
// jmp/call or a system call -- including ones that start inside other instructions -- each
// with its effect on registers, memory and the stack pointer; or, for a list
// of addresses (a captured return-address chain, a crash's jump target),
// what runs from each.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/arch/x86/x86asm"
)

const (
	defaultRetDepth  = 6
	maxRetDepth      = 10
	defaultListDepth = 16
	maxListDepth     = 32
	maxRetSequences  = 500_000
	retStackSlots    = 32
)

type retSeq struct {
	rva     uint32
	text    string
	effect  string
	kind    string // ret, jmp, call
	changed uint32 // register families the sequence changes
	count   int
	reached bool // rva starts an instruction the code reaches
}

// retTerminatorAt prefilters the bytes of the terminators: ret, ret N,
// jmp/call through a register or [register] (FF /2, FF /4, optionally after a
// REX prefix), syscall, sysenter, int 0x80 and int 0x2e.
func retTerminatorAt(data []byte, p int) bool {
	branch := func(m byte) bool { return (m>>3)&7 == 2 || (m>>3)&7 == 4 }
	next := func(i int) (byte, bool) {
		if p+i < len(data) {
			return data[p+i], true
		}
		return 0, false
	}
	switch b := data[p]; {
	case b == 0xC3 || b == 0xC2:
		return true
	case b == 0xFF:
		m, ok := next(1)
		return ok && branch(m)
	case b >= 0x40 && b <= 0x4F:
		ff, ok1 := next(1)
		m, ok2 := next(2)
		return ok1 && ok2 && ff == 0xFF && branch(m)
	case b == 0x0F:
		n, ok := next(1)
		return ok && (n == 0x05 || n == 0x34)
	case b == 0xCD:
		n, ok := next(1)
		return ok && (n == 0x80 || n == 0x2E)
	}
	return false
}

// retTerminatorKind is ret, jmp or call (through a register or a
// register-based memory operand), sys, or "" for anything else. jmp/call
// through a fixed address (import slots) are ordinary calls, not terminators.
func retTerminatorKind(inst x86asm.Inst) string {
	switch inst.Op {
	case x86asm.RET:
		return "ret"
	case x86asm.SYSCALL, x86asm.SYSENTER:
		return "sys"
	case x86asm.INT:
		if imm, ok := inst.Args[0].(x86asm.Imm); ok && (imm == 0x80 || imm == 0x2E) {
			return "sys"
		}
	case x86asm.JMP, x86asm.CALL:
		switch a := inst.Args[0].(type) {
		case x86asm.Reg:
			return strings.ToLower(inst.Op.String())
		case x86asm.Mem:
			if a.Base != x86asm.RIP && (a.Base != 0 || a.Index != 0) && a.Segment == 0 {
				return strings.ToLower(inst.Op.String())
			}
		}
	}
	return ""
}

// breaksSequence: control flow, or an instruction that stops execution.
func breaksSequence(inst x86asm.Inst) bool {
	op := inst.Op.String()
	return strings.HasPrefix(op, "J") || strings.HasPrefix(op, "LOOP") || strings.HasPrefix(op, "RET") ||
		strings.HasPrefix(op, "IRET") || strings.HasPrefix(op, "INT") || strings.HasPrefix(op, "UD") ||
		strings.HasPrefix(op, "SYS") || op == "CALL" || op == "LCALL" || op == "LJMP" || op == "LRET" || op == "HLT"
}

// sequenceAt decodes s..p and the terminator at p: at most depth
// instructions before it, none of them control flow, ending exactly at p.
func sequenceAt(data []byte, s, p, mode, depth int) ([]x86asm.Inst, bool) {
	var out []x86asm.Inst
	for pos := s; pos < p; {
		inst, err := x86asm.Decode(data[pos:], mode)
		if err != nil || inst.Len == 0 || breaksSequence(inst) || len(out) == depth {
			return nil, false
		}
		out = append(out, inst)
		pos += inst.Len
		if pos > p {
			return nil, false
		}
	}
	term, err := x86asm.Decode(data[p:], mode)
	if err != nil || retTerminatorKind(term) == "" {
		return nil, false
	}
	return append(out, term), true
}

func sequenceText(insts []x86asm.Inst, va uint64) string {
	parts := make([]string, len(insts))
	for i, inst := range insts {
		parts[i] = x86asm.IntelSyntax(inst, va, nil)
		va += uint64(inst.Len)
	}
	return strings.Join(parts, " ; ")
}

// sequenceEffect runs insts from a state where every register holds its own
// name and the stack holds stack[0x0], stack[0x8], ...: the changed
// registers, memory writes, the stack pointer and where the terminator goes.
func sequenceEffect(bin *cgBinary, insts []x86asm.Inst, va uint64) (string, uint32) {
	t := newSymTable(bin)
	t.raw = true
	st := newAbstractState(bin.is64)
	st.syms = t
	for family := 0; family < 16; family++ {
		if family != 4 {
			st.regs[family] = abstractValue{kind: 2, sym: int32(family + 1)}
		}
	}
	for i := 0; i < retStackSlots; i++ {
		off := int64(i) * t.conv.slot
		st.stack[off] = t.intern(flowSym{kind: symLoad, base: 0, off: off, width: uint8(t.wide), depth: 1})
	}
	var m flowMentions
	var writes []string
	last := len(insts) - 1
	for _, inst := range insts[:last] {
		if mem, ok := inst.Args[0].(x86asm.Mem); ok && instructionUsuallyWritesFirst(strings.ToUpper(inst.Op.String())) {
			target := "[" + t.describe(effectiveAddress(st, mem, va, inst.Len), &m) + "]"
			value := "?"
			if inst.Args[1] != nil {
				if v := readOperandWithStatic(st, inst.Args[1], bin.is64, va, inst.Len, inst.MemBytes*8, bin); v.kind != 0 {
					value = t.describe(v, &m)
				} else if r, ok := inst.Args[1].(x86asm.Reg); ok {
					value = strings.ToLower(r.String())
				}
			}
			if strings.HasPrefix(inst.Op.String(), "MOV") {
				writes = append(writes, target+"="+value)
			} else {
				writes = append(writes, strings.ToLower(inst.Op.String())+" "+target+", "+value)
			}
		}
		executeAbstractInstruction(&st, inst, bin, va)
		va += uint64(inst.Len)
	}
	var parts []string
	var changed uint32
	for family := 0; family < 16; family++ {
		if family == 4 {
			continue
		}
		v := st.regs[family]
		if v.kind == 2 && v.sym == int32(family+1) && v.stack == 0 && v.bits == 0 {
			continue
		}
		changed |= 1 << family
		parts = append(parts, strings.ToLower(gprDisplayName(family, t.wide))+"="+t.describe(v, &m))
	}
	parts = append(parts, writes...)
	term := insts[last]
	sp := st.regs[4]
	switch retTerminatorKind(term) {
	case "ret":
		if !sp.isStack() {
			parts = append(parts, "ret with sp="+t.describe(sp, &m))
			break
		}
		next := t.describe(st.stack[sp.stack], &m)
		pop := t.conv.slot
		if imm, ok := term.Args[0].(x86asm.Imm); ok {
			pop += int64(imm)
		}
		parts = append(parts, fmt.Sprintf("sp%+#x", sp.stack+pop), "ret to "+next)
	default:
		if !sp.isStack() {
			parts = append(parts, "sp="+t.describe(sp, &m))
		} else if sp.stack != 0 {
			parts = append(parts, fmt.Sprintf("sp%+#x", sp.stack))
		}
		if retTerminatorKind(term) == "sys" {
			parts = append(parts, x86asm.IntelSyntax(term, va, nil))
			break
		}
		var v abstractValue
		switch a := term.Args[0].(type) {
		case x86asm.Reg:
			v = readRegister(st, a)
		case x86asm.Mem:
			v = t.load(effectiveAddress(st, a, va, term.Len), t.wide)
		}
		target := "?"
		if v.kind != 0 {
			target = t.describe(v, &m)
		}
		parts = append(parts, retTerminatorKind(term)+" to "+target)
	}
	return strings.Join(parts, "; "), changed
}

type retFilter struct {
	kinds       map[string]bool
	family      int // -1: any
	query       string
	depth       int
	maxBytes    int
	reachedOnly bool
}

func (f *retFilter) keep(s *retSeq) bool {
	if f.kinds != nil && !f.kinds[s.kind] {
		return false
	}
	if f.family >= 0 && s.changed&(1<<f.family) == 0 {
		return false
	}
	return f.query == "" || strings.Contains(strings.ToLower(s.text+" -- "+s.effect), f.query)
}

// scanRetSequences finds the sequences ending at every terminator byte of
// the executable sections, one entry per distinct text. Its address is the
// lowest one where the code reaches the start, else the lowest of all.
func scanRetSequences(bin *cgBinary, reachable *rvaBits, f *retFilter) (map[string]*retSeq, bool) {
	isReached := func(rva uint32) bool { return reachable != nil && reachable.has(rva) }
	better := func(rva uint32, reached bool, s *retSeq) bool {
		return reached != s.reached && reached || reached == s.reached && rva < s.rva
	}
	mode := 32
	if bin.is64 {
		mode = 64
	}
	type chunk struct {
		sec    cgSection
		lo, hi int
	}
	var chunks []chunk
	const chunkSize = 1 << 20
	for _, sec := range bin.execSections {
		for lo := 0; lo < len(sec.data); lo += chunkSize {
			chunks = append(chunks, chunk{sec, lo, min(lo+chunkSize, len(sec.data))})
		}
	}
	parts := make([]map[string]*retSeq, len(chunks))
	var total atomic.Int64
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < analysisThreads(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(chunks) {
					return
				}
				c := chunks[i]
				found := map[string]*retSeq{}
				parts[i] = found
				for p := c.lo; p < c.hi; p++ {
					if !retTerminatorAt(c.sec.data, p) {
						continue
					}
					for s := max(0, p-f.maxBytes); s <= p; s++ {
						rva := c.sec.rva + uint32(s)
						reached := isReached(rva)
						if f.reachedOnly && !reached {
							continue
						}
						insts, ok := sequenceAt(c.sec.data, s, p, mode, f.depth)
						if !ok {
							continue
						}
						va := bin.imageBase + uint64(rva)
						text := sequenceText(insts, va)
						if seq, seen := found[text]; seen {
							seq.count++
							if better(rva, reached, seq) {
								seq.rva, seq.reached = rva, reached
							}
							continue
						}
						if total.Load() >= maxRetSequences {
							continue
						}
						effect, changed := sequenceEffect(bin, insts, va)
						seq := &retSeq{rva: rva, text: text, effect: effect, kind: retTerminatorKind(insts[len(insts)-1]), changed: changed, count: 1, reached: reached}
						if f.keep(seq) {
							found[text] = seq
							total.Add(1)
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	merged := map[string]*retSeq{}
	for _, found := range parts {
		for text, s := range found {
			if m, ok := merged[text]; ok {
				m.count += s.count
				if better(s.rva, s.reached, m) {
					m.rva, m.reached = s.rva, s.reached
				}
			} else {
				merged[text] = s
			}
		}
	}
	return merged, total.Load() >= maxRetSequences
}

func parseRetFilter(input AnalyzeInput, listMode bool) (*retFilter, error) {
	f := &retFilter{family: -1, query: strings.ToLower(strings.TrimSpace(input.Query)), depth: defaultRetDepth, reachedOnly: input.ReachedOnly}
	limit := maxRetDepth
	if listMode {
		f.depth, limit = defaultListDepth, maxListDepth
	}
	if input.Count != 0 {
		if input.Count < 1 || input.Count > limit {
			return nil, fmt.Errorf("ret_search count is the number of instructions before the terminator: 1..%d", limit)
		}
		f.depth = input.Count
	}
	f.maxBytes = f.depth * 5
	if raw := strings.ToLower(strings.TrimSpace(input.Findings)); raw != "" && raw != "all" {
		f.kinds = map[string]bool{}
		for _, k := range strings.Split(raw, ",") {
			k = strings.TrimSpace(k)
			if k != "ret" && k != "jmp" && k != "call" && k != "sys" {
				return nil, fmt.Errorf("ret_search findings: unknown terminator %q (use a comma list of ret, jmp, call, sys)", k)
			}
			f.kinds[k] = true
		}
	}
	if r := strings.TrimSpace(input.Register); r != "" {
		family, _, ok := parseGPRName(r)
		if !ok || family == 4 {
			return nil, fmt.Errorf("ret_search register: %q is not a general-purpose register other than the stack pointer (use query=\"sp=\" for stack pointer changes)", r)
		}
		f.family = family
	}
	return f, nil
}

func opRetSearch(input AnalyzeInput) (string, error) {
	if input.MaxOutputChars > 0 && input.MaxOutputChars < 256 {
		return "", fmt.Errorf("ret_search max_output_chars must be at least 256")
	}
	sb, err := loadSearchBinary(input.FilePath)
	if err != nil {
		return "", err
	}
	bin := sb.bin
	if bin.arch != "x86" && bin.arch != "x64" {
		return "", fmt.Errorf("ret_search supports x86/x64 binaries (got %s)", bin.arch)
	}
	listMode := strings.TrimSpace(input.VA) != ""
	filter, err := parseRetFilter(input, listMode)
	if err != nil {
		return "", err
	}
	capacity := input.MaxOutputChars
	if capacity <= 0 {
		capacity = defaultAnalyzeOutputChars
	}
	// base_addr: where the module is loaded. Listed addresses are given and
	// rows are printed at that base; instruction operands keep image addresses.
	shift := uint64(0)
	if strings.TrimSpace(input.BaseAddr) != "" {
		base, err := parseHexAddr(input.BaseAddr)
		if err != nil {
			return "", fmt.Errorf("ret_search base_addr: %q is not a hex address (the module's load base, e.g. 0x7ff812340000)", input.BaseAddr)
		}
		shift = base - bin.imageBase
	}
	loc := &xrefLocator{imageBase: bin.imageBase, funcs: bin.funcTable, symbols: bin.symbols}
	place := func(rva uint32) string {
		label := "unreached"
		if sb.reachable != nil && sb.reachable.has(rva) {
			label = "reached"
		}
		if name, _ := loc.function(bin.imageBase + uint64(rva)); name != "" {
			return label + " ; in " + name
		}
		return label
	}
	if listMode {
		return retSearchList(input, bin, filter, capacity, shift, place)
	}
	seqs, capped := scanRetSequences(bin, sb.reachable, filter)
	rows := make([]*retSeq, 0, len(seqs))
	addresses := 0
	for _, s := range seqs {
		rows = append(rows, s)
		addresses += s.count
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].rva < rows[j].rva })
	var heading strings.Builder
	fmt.Fprintf(&heading, "Sequences: %d distinct at %d addresses (up to %d instructions before ret, jmp/call through a register, or a system call)", len(rows), addresses, filter.depth)
	if filter.reachedOnly {
		heading.WriteString("; only starts the code reaches")
	}
	if shift != 0 {
		fmt.Fprintf(&heading, "\nAddresses at base 0x%x (image base 0x%x; operands keep image addresses)", bin.imageBase+shift, bin.imageBase)
	}
	if capped {
		fmt.Fprintf(&heading, "\nStopped collecting at %d sequences: narrow with findings, register or query.", maxRetSequences)
	}
	return instructionSearchPage(input, capacity, heading.String(), len(rows), true, "sequences", slices.Values(rows),
		func(s *retSeq) string {
			times := ""
			if s.count > 1 {
				times = fmt.Sprintf(" (x%d)", s.count)
			}
			return fmt.Sprintf("  0x%x: %s  -- %s%s  [%s]", bin.imageBase+uint64(s.rva)+shift, s.text, s.effect, times, place(s.rva))
		}), nil
}

// retSearchList decodes from each listed address up to a terminator, any
// other control flow, or the depth.
func retSearchList(input AnalyzeInput, bin *cgBinary, filter *retFilter, capacity int, shift uint64, place func(uint32) string) (string, error) {
	mode := 32
	if bin.is64 {
		mode = 64
	}
	var rows []string
	for _, field := range strings.Split(input.VA, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		shown, err := parseHexAddr(field)
		if err != nil {
			return "", fmt.Errorf("ret_search va: %q is not a hex address (list addresses separated by commas)", field)
		}
		va := shown - shift
		var sec *cgSection
		if va >= bin.imageBase && va-bin.imageBase <= 0xFFFFFFFF {
			sec = sectionContainingRVA(bin.execSections, uint32(va-bin.imageBase))
		}
		if sec == nil {
			hint := fmt.Sprintf("for a live address pass base_addr= the module's load base (image base 0x%x)", bin.imageBase)
			if shift != 0 {
				hint = fmt.Sprintf("base_addr 0x%x, image address 0x%x", bin.imageBase+shift, va)
			}
			rows = append(rows, fmt.Sprintf("  0x%x: not in an executable section of this module (%s)", shown, hint))
			continue
		}
		rva := uint32(va - bin.imageBase)
		var insts []x86asm.Inst
		end := "stops after the count limit"
		for pos := int(rva - sec.rva); len(insts) <= filter.depth && pos < len(sec.data); {
			inst, err := x86asm.Decode(sec.data[pos:], mode)
			if err != nil || inst.Len == 0 {
				end = "invalid instruction follows"
				break
			}
			insts = append(insts, inst)
			pos += inst.Len
			if retTerminatorKind(inst) != "" {
				end = ""
				break
			}
			if breaksSequence(inst) {
				end = "ends at a branch"
				break
			}
		}
		text := sequenceText(insts, va)
		effect := ""
		if end == "" {
			effect, _ = sequenceEffect(bin, insts, va)
		} else {
			effect = end
		}
		rows = append(rows, fmt.Sprintf("  0x%x: %s  -- %s  [%s]", shown, text, effect, place(rva)))
	}
	heading := fmt.Sprintf("Decoded %d addresses (up to %d instructions each)", len(rows), filter.depth)
	if shift != 0 {
		heading += fmt.Sprintf("; addresses at base 0x%x (image base 0x%x; operands keep image addresses)", bin.imageBase+shift, bin.imageBase)
	}
	return instructionSearchPage(input, capacity, heading, len(rows), true, "addresses", slices.Values(rows),
		func(s string) string { return s }), nil
}
