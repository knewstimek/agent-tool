package analyze

// dataflow_search (agent_tool_help analyze/dataflow_search).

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
	maxFlowSymbols     = 4096
	maxLoadDepth       = 3
	maxDataflowResults = 200_000
)

const (
	symStack uint8 = iota // the stack pointer at entry (id 0)
	symEntry              // a register's value at entry
	symLoad               // a value loaded from base+off
)

type flowSym struct {
	kind  uint8
	reg   int8  // symEntry: register family
	width uint8 // symLoad: bits read
	depth uint8
	base  int32 // symLoad: address symbol; -1 when off is an absolute address
	off   int64
}

// symTable names one function's symbols. Two loads of the same address are
// one symbol: "[arg1+0x8]" is the value read from that field, whenever read.
type symTable struct {
	entries []flowSym
	index   map[flowSym]int32
	bin     *cgBinary
	conv    *callConv
	wide    int
	// raw names registers by name (rcx) and the stack as stack[0x8]: for an
	// instruction sequence entered anywhere (ret_search), not a function.
	raw bool
}

func newSymTable(bin *cgBinary) *symTable {
	t := &symTable{index: map[flowSym]int32{}, bin: bin, conv: convFor(bin), wide: 32}
	if bin.is64 {
		t.wide = 64
	}
	t.entries = append(t.entries, flowSym{kind: symStack})
	for family := 0; family < 16; family++ {
		t.entries = append(t.entries, flowSym{kind: symEntry, reg: int8(family)})
	}
	return t
}

// entryState holds every register's entry value and the stack arguments.
func (t *symTable) entryState() abstractState {
	st := newAbstractState(t.bin.is64)
	st.syms = t
	for family := 0; family < 16; family++ {
		if family != 4 {
			st.regs[family] = abstractValue{kind: 2, sym: int32(family + 1)}
		}
	}
	for i := 0; i < t.conv.stackArgs; i++ {
		off := t.conv.entryStack() + int64(i)*t.conv.slot
		st.stack[off] = t.intern(flowSym{kind: symLoad, base: 0, off: off, width: uint8(t.wide), depth: 1})
	}
	return st
}

func (t *symTable) intern(key flowSym) abstractValue {
	id, ok := t.index[key]
	if !ok {
		if len(t.entries) >= maxFlowSymbols {
			return unknownValue()
		}
		id = int32(len(t.entries))
		t.entries = append(t.entries, key)
		t.index[key] = id
	}
	return abstractValue{kind: 2, sym: id}
}

// load is the value read from address: a symbol when the address is a
// symbol plus an offset (not the stack, whose slots the state tracks) or a
// writable global.
func (t *symTable) load(address abstractValue, width int) abstractValue {
	if width != 8 && width != 16 && width != 32 && width != 64 {
		return unknownValue()
	}
	key := flowSym{kind: symLoad, width: uint8(width)}
	switch {
	case address.kind == 1 && len(address.consts) == 1:
		key.base, key.off, key.depth = -1, int64(address.consts[0]), 1
	case address.kind == 2 && address.sym != 0 && address.bits == 0:
		key.base, key.off, key.depth = address.sym, address.stack, t.entries[address.sym].depth+1
	default:
		return unknownValue()
	}
	if key.depth > maxLoadDepth {
		return unknownValue()
	}
	return t.intern(key)
}

// flowMentions collects what a finding refers to, for the filters: field
// offsets and the inputs (arg1, in_rbx) its values come from.
type flowMentions struct {
	offs  []int64
	roots []string
}

func offText(off int64) string {
	if off == 0 {
		return ""
	}
	return fmt.Sprintf("%+#x", off)
}

func widthName(bits int) string {
	switch bits {
	case 8:
		return "byte"
	case 16:
		return "word"
	case 32:
		return "dword"
	}
	return "qword"
}

func (t *symTable) global(va uint64) string {
	if name, ok := t.bin.symbols[va]; ok {
		return name
	}
	return fmt.Sprintf("0x%x", va)
}

func (t *symTable) name(id int32, m *flowMentions) string {
	s := t.entries[id]
	switch s.kind {
	case symStack:
		return "stack"
	case symEntry:
		name := t.entryName(int(s.reg))
		m.roots = append(m.roots, name)
		return name
	}
	if s.base == 0 && t.raw {
		return fmt.Sprintf("stack[%#x]", s.off)
	}
	if s.base == 0 { // a stack argument
		index := len(t.conv.regs) + int((s.off-t.conv.entryStack())/t.conv.slot) + 1
		name := fmt.Sprintf("arg%d", index)
		m.roots = append(m.roots, name)
		return name
	}
	var addr string
	if s.base < 0 {
		addr = t.global(uint64(s.off))
	} else {
		m.offs = append(m.offs, s.off)
		addr = t.name(s.base, m) + offText(s.off)
	}
	if int(s.width) < t.wide {
		return widthName(int(s.width)) + " [" + addr + "]"
	}
	return "[" + addr + "]"
}

// entryName is arg1.. for the convention's argument registers, else in_rbx.
func (t *symTable) entryName(family int) string {
	if t.raw {
		return strings.ToLower(gprDisplayName(family, t.wide))
	}
	for i, f := range t.conv.regs {
		if f == family {
			return fmt.Sprintf("arg%d", i+1)
		}
	}
	return "in_" + strings.ToLower(gprDisplayName(family, t.wide))
}

func (t *symTable) describe(v abstractValue, m *flowMentions) string {
	switch v.kind {
	case 1:
		parts := make([]string, len(v.consts))
		for i, c := range v.consts {
			parts[i] = fmt.Sprintf("0x%x", c)
		}
		return strings.Join(parts, "|")
	case 2:
		s := "stack"
		if t.raw {
			s = "sp"
		}
		natural := t.wide
		if v.sym != 0 {
			s = t.name(v.sym, m)
			if e := t.entries[v.sym]; e.kind == symLoad && e.base != 0 {
				natural = int(e.width)
			}
			if v.stack != 0 {
				m.offs = append(m.offs, v.stack)
			}
		}
		s += offText(v.stack)
		if v.bits != 0 && int(v.bits) < natural {
			s = fmt.Sprintf("(u%d)%s", v.bits, s)
		}
		return s
	}
	return "?"
}

// derived: the value comes from the function's inputs -- an argument, or a
// load through one. Other registers at entry hold the caller's values
// (saved registers, frame pointer), and globals are not inputs: both are
// named when they appear but do not make a finding.
func (t *symTable) derived(v abstractValue) bool {
	if v.kind != 2 || v.sym == 0 {
		return false
	}
	for id := v.sym; ; {
		s := t.entries[id]
		switch {
		case s.kind == symEntry:
			return t.isInputReg(int(s.reg))
		case s.kind != symLoad || s.base < 0:
			return false
		case s.base == 0: // a stack argument
			return true
		}
		id = s.base
	}
}

// isInputReg: an argument register, or ECX/EDX on x86 (thiscall, fastcall).
func (t *symTable) isInputReg(family int) bool {
	return slices.Contains(t.conv.regs, family) || (!t.bin.is64 && (family == 1 || family == 2))
}

// savedEntry: exactly a non-input register's entry value, as pushed by a
// prologue; never one of a call's arguments.
func (t *symTable) savedEntry(v abstractValue) bool {
	return v.kind == 2 && v.sym != 0 && v.stack == 0 && v.bits == 0 &&
		t.entries[v.sym].kind == symEntry && !t.isInputReg(int(t.entries[v.sym].reg))
}

// argUse is which arguments a callee reads: bit i of regs is its i-th input
// register (inputRegs), stack the stack argument slots up to the highest
// read. An unknown part (indirect call, missing DLL) shows every location,
// stack slots marked argN?.
type argUse struct {
	regs                  uint32
	stack                 int
	regsKnown, stackKnown bool
}

const argUseBudget = 200_000

// inputRegs are the registers a function can receive inputs in.
func (t *symTable) inputRegs() []int {
	if t.bin.is64 {
		return t.conv.regs
	}
	return []int{1, 2} // ECX, EDX
}

// calleeArgUse is the argument use of the function starting at target.
func calleeArgUse(bin *cgBinary, target uint32) argUse {
	bin.argUseMu.Lock()
	u, ok := bin.argUse[target]
	bin.argUseMu.Unlock()
	if ok {
		return u
	}
	u = computeArgUse(bin, target, 0)
	bin.argUseMu.Lock()
	if bin.argUse == nil {
		bin.argUse = map[uint32]argUse{}
	}
	bin.argUse[target] = u
	bin.argUseMu.Unlock()
	return u
}

// computeArgUse runs the callee from its entry and records each input
// register read (or passed on to a call) while it still holds its entry
// value, and each stack argument slot accessed. A thunk (jmp through an
// import slot) takes the imported function's use; depth bounds that chain.
func computeArgUse(bin *cgBinary, target uint32, depth int) argUse {
	fn, ok := functionRangeAt(bin, target)
	if !ok {
		return argUse{}
	}
	mode := 32
	if bin.is64 {
		mode = 64
	}
	if sec := sectionContainingRVA(bin.execSections, target); sec != nil {
		if inst, err := x86asm.Decode(sec.data[target-sec.rva:], mode); err == nil && inst.Op == x86asm.JMP {
			if ref, ok := importCalled(bin, inst, target); ok {
				return importArgUse(bin.path, ref, bin.is64, depth)
			}
		}
	}
	starts, frags := functionStarts(bin)
	var budget atomic.Int64
	budget.Store(argUseBudget)
	code, ok := decodeFunction(bin, fn, frags[target], mode, starts, &budget)
	if !ok || budget.Load() <= 0 {
		return argUse{}
	}
	t := newSymTable(bin)
	regs := t.inputRegs()
	entryStack := t.conv.entryStack()
	u := argUse{regsKnown: true, stackKnown: true}
	runFunctionFlow(bin, code, t.entryState(), flowHooks{before: func(rva uint32, inst x86asm.Inst, st *abstractState) {
		passes := inst.Op == x86asm.CALL || inst.Op == x86asm.LCALL || inst.Op == x86asm.JMP
		for i, family := range regs {
			v := st.regs[family]
			if v.kind == 2 && v.sym == int32(family+1) && v.stack == 0 && (passes || readsRegister(inst, family)) {
				u.regs |= 1 << i
			}
		}
		for _, arg := range inst.Args {
			if mem, ok := arg.(x86asm.Mem); ok {
				key, ok := stackMemoryKey(*st, mem, bin.imageBase+uint64(rva), inst.Len)
				if n := int((key-entryStack)/t.conv.slot) + 1; ok && key >= entryStack && n <= t.conv.stackArgs && n > u.stack {
					u.stack = n
				}
			}
		}
	}})
	return u
}

// readsRegister: inst reads the register family, as an operand or in an
// address (xor r,r and sub r,r only write it).
func readsRegister(inst x86asm.Inst, family int) bool {
	if (inst.Op == x86asm.XOR || inst.Op == x86asm.SUB) && inst.Args[0] == inst.Args[1] {
		return false
	}
	op := strings.ToUpper(inst.Op.String())
	writeOnly := op == "MOV" || op == "MOVZX" || op == "MOVSX" || op == "MOVSXD" || op == "LEA" || op == "POP" ||
		(strings.HasPrefix(op, "SET") && op != "SET")
	for i, arg := range inst.Args {
		switch a := arg.(type) {
		case x86asm.Reg:
			if f, _, _, ok := gprDescriptor(a); ok && f == family && !(i == 0 && writeOnly) {
				return true
			}
		case x86asm.Mem:
			for _, r := range []x86asm.Reg{a.Base, a.Index} {
				if f, _, _, ok := gprDescriptor(r); ok && f == family {
					return true
				}
			}
		}
	}
	return false
}

// importCalled is the imported function a call or jmp at rva goes through
// its import slot to.
func importCalled(bin *cgBinary, inst x86asm.Inst, rva uint32) (importRef, bool) {
	m, ok := inst.Args[0].(x86asm.Mem)
	if !ok || m.Index != 0 || m.Segment != 0 {
		return importRef{}, false
	}
	var slot uint64
	switch {
	case m.Base == x86asm.RIP:
		slot = bin.imageBase + uint64(int64(rva)+int64(inst.Len)+m.Disp)
	case m.Base == 0 && !bin.is64:
		slot = uint64(uint32(m.Disp))
	default:
		return importRef{}, false
	}
	ref, ok := bin.imports[slot]
	return ref, ok
}

// argUseAt is the argument use of the callee of the call at rva.
func (d *dataflowFunc) argUseAt(rva uint32, inst x86asm.Inst) argUse {
	var u argUse
	if rel, ok := inst.Args[0].(x86asm.Rel); ok {
		if target := int64(rva) + int64(inst.Len) + int64(rel); target >= 0 && target <= 0xFFFFFFFF {
			u = calleeArgUse(d.bin, uint32(target))
		}
	} else if ref, ok := importCalled(d.bin, inst, rva); ok {
		u = importArgUse(d.bin.path, ref, d.bin.is64, 0)
	}
	if d.bin.is64 {
		return u
	}
	// x86: the callee's ret N, or the caller's add esp,N after a cdecl call,
	// is the exact stack argument size.
	if n := calleePurge(d.bin, inst, d.va(rva)); n > 0 {
		u.stack, u.stackKnown = n/4, true
	} else if next, ok := d.code.insts[int(rva-d.code.sec.rva)+inst.Len]; ok && next.Op == x86asm.ADD && next.Args[0] == x86asm.ESP {
		if imm, ok := next.Args[1].(x86asm.Imm); ok {
			u.stack, u.stackKnown = int(imm)/4, true
		}
	}
	return u
}

type dataflowFilter struct {
	kinds      map[string]bool // nil: every kind
	hasDisp    bool
	disp       int64
	roots      []string // inputs a finding must mention one of; nil: any
	callTarget string
}

var dataflowKinds = []string{"write", "read", "call", "pass", "return", "compare", "recursion"}

func parseDataflowFilter(input AnalyzeInput, bin *cgBinary) (*dataflowFilter, error) {
	f := &dataflowFilter{callTarget: strings.ToLower(strings.TrimSpace(input.CallTarget))}
	if raw := strings.ToLower(strings.TrimSpace(input.Findings)); raw != "" && raw != "all" {
		f.kinds = map[string]bool{}
		for _, k := range strings.Split(raw, ",") {
			k = strings.TrimSpace(k)
			if !slices.Contains(dataflowKinds, k) {
				return nil, fmt.Errorf("dataflow_search findings: unknown kind %q (use a comma list of %s, or all)", k, strings.Join(dataflowKinds, ", "))
			}
			f.kinds[k] = true
		}
	}
	if f.callTarget != "" {
		if f.kinds == nil {
			f.kinds = map[string]bool{"call": true, "pass": true, "recursion": true}
		}
		for k := range f.kinds {
			if k != "call" && k != "pass" && k != "recursion" {
				return nil, fmt.Errorf("call_target filters calls: use findings=call, pass or recursion with it (got %s)", k)
			}
		}
	}
	if strings.TrimSpace(input.Displacement) != "" {
		v, err := parseInstructionImmediate(input.Displacement)
		if err != nil {
			return nil, fmt.Errorf("invalid displacement %q", input.Displacement)
		}
		f.hasDisp, f.disp = true, int64(v)
	}
	t := newSymTable(bin)
	for _, r := range strings.Split(strings.ToLower(input.Register), ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		var n int
		if _, err := fmt.Sscanf(r, "arg%d", &n); err == nil && n > 0 && fmt.Sprintf("arg%d", n) == r {
			f.roots = append(f.roots, r)
		} else if family, _, ok := parseGPRName(r); ok && t.isInputReg(family) {
			f.roots = append(f.roots, t.entryName(family))
		} else {
			return nil, fmt.Errorf("dataflow_search register: %q is not an input; use arg1, arg2, ... or an argument register (%s), comma-separated", r, t.conv.name)
		}
	}
	return f, nil
}

func (f *dataflowFilter) String() string {
	var parts []string
	if f.kinds != nil {
		var ks []string
		for _, k := range dataflowKinds {
			if f.kinds[k] {
				ks = append(ks, k)
			}
		}
		parts = append(parts, "findings="+strings.Join(ks, ","))
	}
	if f.hasDisp {
		parts = append(parts, fmt.Sprintf("displacement=%#x", f.disp))
	}
	if f.roots != nil {
		parts = append(parts, "input="+strings.Join(f.roots, ","))
	}
	if f.callTarget != "" {
		parts = append(parts, "call_target="+f.callTarget)
	}
	if len(parts) == 0 {
		return "all findings"
	}
	return strings.Join(parts, ", ")
}

// dataflowFunc reports one function's findings.
type dataflowFunc struct {
	bin    *cgBinary
	syms   *symTable
	fn     funcRange
	code   functionCode
	filter *dataflowFilter
	tc     *traceCollector
	// at, when set, is the instruction whose state is kept in atState.
	at      uint32
	atState *abstractState
	atInst  x86asm.Inst
}

func (d *dataflowFunc) add(rva uint32, kind, text string, m *flowMentions) {
	f := d.filter
	if f.kinds != nil && !f.kinds[kind] {
		return
	}
	if f.hasDisp && !slices.Contains(m.offs, f.disp) {
		return
	}
	if f.roots != nil && !slices.ContainsFunc(f.roots, func(r string) bool { return slices.Contains(m.roots, r) }) {
		return
	}
	d.tc.add(rva, text, false, kind)
}

func (d *dataflowFunc) visit(rva uint32, inst x86asm.Inst, st *abstractState) {
	if d.at != 0 && rva == d.at && d.tc.finalPass {
		snap := st.clone()
		d.atState, d.atInst = &snap, inst
	}
	switch inst.Op {
	case x86asm.CALL, x86asm.LCALL:
		d.call(rva, inst, st, "call")
		return
	case x86asm.JMP:
		if isTailCall(inst, *st, d.bin, rva, d.fn) {
			d.call(rva, inst, st, "tail-call")
		} else if len(inst.Args) > 0 {
			if _, rel := inst.Args[0].(x86asm.Rel); !rel {
				d.call(rva, inst, st, "jmp")
			}
		}
		return
	case x86asm.RET, x86asm.LRET:
		if v := st.regs[0]; d.syms.derived(v) {
			var m flowMentions
			d.add(rva, "return", "return "+d.syms.describe(v, &m), &m)
		}
		return
	case x86asm.CMP, x86asm.TEST:
		d.compare(rva, inst, st)
		return
	case x86asm.LEA, x86asm.NOP:
		return
	}
	op := strings.ToUpper(inst.Op.String())
	if strings.HasPrefix(op, "PREFETCH") || strings.HasPrefix(op, "CLFLUSH") {
		return
	}
	for i, arg := range inst.Args {
		mem, ok := arg.(x86asm.Mem)
		if !ok {
			continue
		}
		if i == 0 && instructionUsuallyWritesFirst(op) {
			d.write(rva, inst, st, mem)
		} else {
			d.read(rva, inst, st, mem)
		}
	}
}

func (d *dataflowFunc) va(rva uint32) uint64 { return d.bin.imageBase + uint64(rva) }

// memText is a memory operand as its symbolic address, or as written when
// the address is not known.
func (d *dataflowFunc) memText(inst x86asm.Inst, addr abstractValue, mem x86asm.Mem, m *flowMentions) string {
	prefix := ""
	if bits := inst.MemBytes * 8; bits > 0 && bits < d.syms.wide {
		prefix = widthName(bits) + " "
	}
	switch {
	case addr.kind == 2:
		return prefix + "[" + d.syms.describe(addr, m) + "]"
	case addr.kind == 1 && len(addr.consts) == 1:
		return prefix + "[" + d.syms.global(addr.consts[0]) + "]"
	}
	m.offs = append(m.offs, memDisp(mem))
	var parts []string
	if mem.Base != 0 {
		parts = append(parts, strings.ToLower(mem.Base.String()))
	}
	if mem.Index != 0 {
		parts = append(parts, fmt.Sprintf("%s*%d", strings.ToLower(mem.Index.String()), mem.Scale))
	}
	text := strings.Join(parts, "+")
	if disp := memDisp(mem); disp != 0 || text == "" {
		if text == "" {
			text = fmt.Sprintf("%#x", uint64(disp))
		} else {
			text += offText(disp)
		}
	}
	return prefix + "[" + text + "]"
}

// operand is an instruction operand's value and its text.
func (d *dataflowFunc) operand(rva uint32, inst x86asm.Inst, st *abstractState, arg x86asm.Arg, m *flowMentions) (abstractValue, string) {
	switch a := arg.(type) {
	case x86asm.Imm:
		v := constantValue(uint64(int64(a)))
		return v, d.syms.describe(v, m)
	case x86asm.Reg:
		if _, _, _, gpr := gprDescriptor(a); gpr {
			if v := readRegister(*st, a); v.kind != 0 {
				return v, d.syms.describe(v, m)
			}
		}
		return unknownValue(), strings.ToLower(a.String())
	case x86asm.Mem:
		v := readOperandWithStatic(*st, a, d.bin.is64, d.va(rva), inst.Len, inst.MemBytes*8, d.bin)
		if v.kind != 0 {
			return v, d.syms.describe(v, m)
		}
		return v, d.memText(inst, effectiveAddress(*st, a, d.va(rva), inst.Len), a, m)
	}
	return unknownValue(), "?"
}

func (d *dataflowFunc) write(rva uint32, inst x86asm.Inst, st *abstractState, mem x86asm.Mem) {
	addr := effectiveAddress(*st, mem, d.va(rva), inst.Len)
	if (addr.kind == 2 && addr.sym == 0) || (addr.kind == 0 && isStackOrRIP(mem.Base)) { // a local
		return
	}
	var m flowMentions
	target := d.memText(inst, addr, mem, &m)
	value, valueText := unknownValue(), ""
	if len(inst.Args) > 1 {
		value, valueText = d.operand(rva, inst, st, inst.Args[1], &m)
	}
	if !d.syms.derived(addr) && !d.syms.derived(value) {
		return
	}
	op := strings.ToLower(inst.Op.String())
	text := op + " " + target
	if strings.HasPrefix(op, "mov") && valueText != "" {
		text = "write " + target + " = " + valueText
	} else if valueText != "" {
		text += ", " + valueText
	}
	d.add(rva, "write", text, &m)
}

func (d *dataflowFunc) read(rva uint32, inst x86asm.Inst, st *abstractState, mem x86asm.Mem) {
	addr := effectiveAddress(*st, mem, d.va(rva), inst.Len)
	if !d.syms.derived(addr) {
		return
	}
	var m flowMentions
	d.add(rva, "read", "read "+d.memText(inst, addr, mem, &m), &m)
}

func (d *dataflowFunc) compare(rva uint32, inst x86asm.Inst, st *abstractState) {
	var m flowMentions
	var texts []string
	hit := false
	for _, arg := range inst.Args {
		if arg == nil {
			break
		}
		v, text := d.operand(rva, inst, st, arg, &m)
		if mem, ok := arg.(x86asm.Mem); ok && d.syms.derived(effectiveAddress(*st, mem, d.va(rva), inst.Len)) {
			hit = true
		}
		hit = hit || d.syms.derived(v)
		texts = append(texts, text)
	}
	if hit {
		d.add(rva, "compare", strings.ToLower(inst.Op.String())+" "+strings.Join(texts, ", "), &m)
	}
}

// callTarget is the target's text and whether it comes from the inputs.
func (d *dataflowFunc) callTarget(rva uint32, inst x86asm.Inst, st *abstractState, m *flowMentions) (string, bool) {
	if len(inst.Args) > 0 {
		var v abstractValue
		suffix := ""
		switch a := inst.Args[0].(type) {
		case x86asm.Mem:
			addr := effectiveAddress(*st, a, d.va(rva), inst.Len)
			if d.bin.guardSlot != 0 && addr.kind == 1 && len(addr.consts) == 1 && addr.consts[0] == d.bin.guardSlot {
				v, suffix = st.regs[0], " (CFG dispatch)"
			} else if addr.kind == 2 && addr.sym != 0 {
				v = d.syms.load(addr, d.syms.wide)
			}
		case x86asm.Reg:
			v = readRegister(*st, a)
		}
		if v.kind == 2 && v.sym != 0 {
			text := d.syms.describe(v, m) + suffix
			// [[x]+N]: slot N/ptr of the table x points to (a vtable).
			if e := d.syms.entries[v.sym]; e.kind == symLoad && e.base > 0 && v.stack == 0 {
				if b := d.syms.entries[e.base]; b.kind == symLoad && b.off == 0 && e.off >= 0 {
					text += fmt.Sprintf(" (vtable slot %d)", e.off/int64(d.syms.wide/8))
				}
			}
			return text, d.syms.derived(v)
		}
	}
	return describeCallTarget(inst, *st, d.bin, rva), false
}

func (d *dataflowFunc) call(rva uint32, inst x86asm.Inst, st *abstractState, verb string) {
	var m flowMentions
	target, targetDerived := d.callTarget(rva, inst, st, &m)
	if verb == "jmp" && !targetDerived {
		return
	}
	if d.filter.callTarget != "" && !strings.Contains(strings.ToLower(target), d.filter.callTarget) {
		return
	}
	self := false
	if rel, ok := inst.Args[0].(x86asm.Rel); ok && verb == "call" {
		self = int64(rva)+int64(inst.Len)+int64(rel) == int64(d.fn.begin)
	}
	var parts, unchanged []string
	argsDerived := false
	// An argument location still holding its own entry value may be a
	// leftover the callee ignores, and a saved register is the caller's:
	// neither is listed. Recursion reports the unchanged ones.
	note := func(label, entry string, v abstractValue) {
		if v.kind == 0 || d.syms.savedEntry(v) {
			return
		}
		var vm flowMentions
		text := d.syms.describe(v, &vm)
		if text == entry {
			unchanged = append(unchanged, entry)
			return
		}
		m.offs, m.roots = append(m.offs, vm.offs...), append(m.roots, vm.roots...)
		parts = append(parts, label+"="+text)
		argsDerived = argsDerived || d.syms.derived(v)
	}
	use := d.argUseAt(rva, inst)
	regs := len(d.syms.conv.regs)
	for _, a := range d.syms.conv.arguments(*st, verb != "call") {
		if a.family >= 0 && use.regsKnown && use.regs&(1<<(a.index-1)) == 0 {
			continue
		}
		if a.family < 0 && use.stackKnown && a.index-regs > use.stack {
			continue
		}
		label := fmt.Sprintf("arg%d", a.index)
		if a.family < 0 && !use.stackKnown {
			note(label+"?", label, a.value)
		} else {
			note(label, label, a.value)
		}
	}
	if !d.bin.is64 { // thiscall / fastcall registers
		for i, family := range []int{1, 2} {
			if use.regsKnown && use.regs&(1<<i) == 0 {
				continue
			}
			name := strings.ToLower(gprDisplayName(family, 32))
			note(name, "in_"+name, st.regs[family])
		}
	}
	with := ""
	if len(parts) > 0 {
		with = " with " + strings.Join(parts, ", ")
	}
	switch {
	case self:
		text := "calls itself" + with
		if len(unchanged) > 0 {
			sep := "; "
			if with == "" {
				sep = " "
			}
			text += sep + "passes " + strings.Join(unchanged, ", ") + " unchanged"
			m.roots = append(m.roots, unchanged...)
		}
		d.add(rva, "recursion", text, &m)
	case targetDerived:
		d.add(rva, "call", verb+" "+target+with, &m)
	case argsDerived:
		d.add(rva, "pass", verb+" "+target+with, &m)
	}
}

// runDataflow analyses the functions whose entries are in only (all when
// nil); with at set, it keeps the state before that instruction.
func runDataflow(bin *cgBinary, filter *dataflowFilter, only map[uint32]bool, at uint32) ([]valueTraceHit, *dataflowFunc, bool, bool) {
	starts, frags := functionStarts(bin)
	var budget atomic.Int64
	budget.Store(instructionSearchBudget)
	mode := 32
	if bin.is64 {
		mode = 64
	}
	workers := analysisThreads()
	if only != nil {
		workers = 1
	}
	results := make([]*traceCollector, workers)
	var atFunc *dataflowFunc
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		tc := newTraceCollector(instructionSearchSpec{findings: "all"}, maxDataflowResults)
		results[w] = tc
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(bin.funcTable) || budget.Load() <= 0 {
					return
				}
				fn := bin.funcTable[i]
				if fn.owner != 0 || (only != nil && !only[fn.begin]) {
					continue
				}
				code, ok := decodeFunction(bin, fn, frags[fn.begin], mode, starts, &budget)
				if !ok {
					continue
				}
				syms := newSymTable(bin)
				d := &dataflowFunc{bin: bin, syms: syms, fn: fn, code: code, filter: filter, tc: tc, at: at}
				runFunctionFlow(bin, code, syms.entryState(), flowHooks{
					pass:   func(final bool) { tc.finalPass = final },
					before: d.visit,
				})
				if only != nil {
					atFunc = d
				}
			}
		}()
	}
	wg.Wait()
	capped := false
	for _, tc := range results {
		capped = capped || len(tc.traces) >= maxDataflowResults
	}
	return dropLoopVariants(mergeTraceCollectors(results, maxDataflowResults)), atFunc, budget.Load() > 0, capped
}

// dropLoopVariants keeps one possible finding per address and kind, none
// when a confirmed one is there: a loop's early iterations leave a variant
// for each value set before the states converge.
func dropLoopVariants(traces []valueTraceHit) []valueTraceHit {
	key := func(h valueTraceHit) string { return fmt.Sprintf("%x:%s", h.rva, h.kind) }
	confirmed := map[string]bool{}
	for _, h := range traces {
		if !h.possible {
			confirmed[key(h)] = true
		}
	}
	kept := map[string]bool{}
	out := traces[:0]
	for _, h := range traces {
		if h.possible {
			k := key(h)
			if confirmed[k] || kept[k] {
				continue
			}
			kept[k] = true
		}
		out = append(out, h)
	}
	return out
}

func opDataflowSearch(input AnalyzeInput) (string, error) {
	if input.MaxOutputChars > 0 && input.MaxOutputChars < 256 {
		return "", fmt.Errorf("dataflow_search max_output_chars must be at least 256")
	}
	sb, err := loadSearchBinary(input.FilePath)
	if err != nil {
		return "", err
	}
	bin := sb.bin
	if bin.arch != "x86" && bin.arch != "x64" {
		return "", fmt.Errorf("dataflow_search supports x86/x64 binaries (got %s)", bin.arch)
	}
	filter, err := parseDataflowFilter(input, bin)
	if err != nil {
		return "", err
	}
	var heading strings.Builder
	var only map[uint32]bool
	var at uint32
	if input.selection != nil {
		only = map[uint32]bool{}
		for va := range input.selection {
			if va >= bin.imageBase && va-bin.imageBase <= 0xffffffff {
				only[uint32(va-bin.imageBase)] = true
			}
		}
	}
	if strings.TrimSpace(input.VA) != "" {
		va, err := parseHexAddr(input.VA)
		if err != nil {
			return "", fmt.Errorf("invalid va %q: %v", input.VA, err)
		}
		if va < bin.imageBase || va-bin.imageBase > 0xFFFFFFFF {
			return "", fmt.Errorf("va 0x%x is outside the image (base 0x%x)", va, bin.imageBase)
		}
		at = uint32(va - bin.imageBase)
		fn := findFunc(bin.funcTable, at)
		if fn != nil && fn.owner != 0 {
			fn = findFunc(bin.funcTable, fn.owner)
		}
		if fn == nil {
			return "", fmt.Errorf("va 0x%x is not inside a known function; run function_at va=0x%x to find its start, or decompile/disassemble it", va, va)
		}
		only = map[uint32]bool{fn.begin: true}
		entry := bin.imageBase + uint64(fn.begin)
		fmt.Fprintf(&heading, "Function 0x%x %s\n", entry, functionName(bin, entry))
	}
	traces, d, complete, capped := runDataflow(bin, filter, only, at)
	conv := convFor(bin)
	fmt.Fprintf(&heading, "Arguments: %s\n", conv.name)
	if only != nil && input.selection == nil {
		writeDataflowState(&heading, bin, d, at)
	}
	fmt.Fprintf(&heading, "Dataflow findings: %d (%s)", len(traces), filter)
	if capped {
		fmt.Fprintf(&heading, "\nStopped collecting at %d findings: narrow with findings, displacement, register or call_target, or give va.", maxDataflowResults)
	}
	capacity := input.MaxOutputChars
	if capacity <= 0 {
		capacity = defaultAnalyzeOutputChars
	}
	if input.GroupByFunction {
		groups := groupDataflow(bin, traces)
		return instructionSearchPage(input, capacity, heading.String(), len(groups), complete, "functions",
			slices.Values(groups), func(g dataflowGroup) string {
				if v := input.view; v != nil {
					row := resultRow{"kind": "function", "total": g.total, "summary": g.text}
					if g.va != 0 {
						v.address(row, "", g.va)
					}
					v.add(row)
				}
				return g.text
			}), nil
	}
	loc := &xrefLocator{imageBase: bin.imageBase, funcs: bin.funcTable, symbols: bin.symbols}
	return instructionSearchPage(input, capacity, heading.String(), len(traces), complete, "findings", slices.Values(traces),
		func(h valueTraceHit) string {
			va := bin.imageBase + uint64(h.rva)
			confidence := "confirmed"
			if h.possible {
				confidence = "possible"
			}
			label := ""
			if only == nil {
				if name, _ := loc.function(va); name != "" {
					label = "  ; in " + name
				}
			}
			if v := input.view; v != nil {
				row := resultRow{"kind": h.kind, "confidence": confidence, "text": h.text}
				v.address(row, "", va)
				if _, fn := loc.function(va); fn != 0 {
					v.address(row, "function_", fn)
				}
				v.add(row)
				return ""
			}
			return fmt.Sprintf("  [%s] 0x%x: %s%s", confidence, va, h.text, label)
		}), nil
}

func functionName(bin *cgBinary, va uint64) string {
	if name := bin.symbols[va]; name != "" {
		return name
	}
	return fmt.Sprintf("sub_%x", va)
}

// writeDataflowState prints where each register's value came from before
// the instruction at at.
func writeDataflowState(out *strings.Builder, bin *cgBinary, d *dataflowFunc, at uint32) {
	if d == nil || d.atState == nil {
		if d != nil && at != d.fn.begin {
			fmt.Fprintf(out, "0x%x is not an instruction reached from the function entry (mid-instruction, data, or unreachable code); give an address from disassemble.\n", bin.imageBase+uint64(at))
		}
		return
	}
	if at == d.fn.begin {
		return
	}
	va := bin.imageBase + uint64(at)
	st := d.atState
	fmt.Fprintf(out, "State before 0x%x: %s\n", va, x86asm.IntelSyntax(d.atInst, va, nil))
	var m flowMentions
	var callers []string
	for family := 0; family < 16; family++ {
		v := st.regs[family]
		switch {
		case v.kind == 0:
		case d.syms.savedEntry(v):
			callers = append(callers, gprDisplayName(family, d.syms.wide))
		default:
			fmt.Fprintf(out, "  %s = %s\n", gprDisplayName(family, d.syms.wide), d.syms.describe(v, &m))
		}
	}
	if len(callers) > 0 {
		fmt.Fprintf(out, "  unchanged since entry (the caller's values): %s\n", strings.Join(callers, " "))
	}
	for _, arg := range d.atInst.Args {
		mem, ok := arg.(x86asm.Mem)
		if !ok {
			continue
		}
		addr := effectiveAddress(*st, mem, va, d.atInst.Len)
		if addr.kind == 0 {
			continue
		}
		text := d.syms.describe(addr, &m)
		if (addr.kind == 2 && addr.sym != 0) || addr.kind == 1 {
			if v := d.syms.load(addr, d.syms.wide); v.kind == 2 {
				text += " (holds " + d.syms.describe(v, &m) + ")"
			}
		}
		fmt.Fprintf(out, "  operand %s: address %s\n", d.memText(d.atInst, unknownValue(), mem, &m), text)
	}
	out.WriteString("These hold on every path to this instruction; registers not listed are unknown.\n")
}

type dataflowGroup struct {
	va    uint64
	total int
	text  string
}

func groupDataflow(bin *cgBinary, traces []valueTraceHit) []dataflowGroup {
	type counts struct {
		total  int
		byKind map[string]int
	}
	byEntry := map[uint32]*counts{}
	for _, h := range traces {
		entry := uint32(0)
		if fn := findFunc(bin.funcTable, h.rva); fn != nil {
			entry = fn.entry()
		}
		c := byEntry[entry]
		if c == nil {
			c = &counts{byKind: map[string]int{}}
			byEntry[entry] = c
		}
		c.total++
		c.byKind[h.kind]++
	}
	groups := make([]dataflowGroup, 0, len(byEntry))
	for entry, c := range byEntry {
		var parts []string
		for _, k := range dataflowKinds {
			if n := c.byKind[k]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", k, n))
			}
		}
		va := bin.imageBase + uint64(entry)
		groups = append(groups, dataflowGroup{va: va, total: c.total,
			text: fmt.Sprintf("  0x%x %s: %d findings (%s)", va, functionName(bin, va), c.total, strings.Join(parts, ", "))})
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].total != groups[j].total {
			return groups[i].total > groups[j].total
		}
		return groups[i].va < groups[j].va
	})
	return groups
}
