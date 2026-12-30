package analyze

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knewstimek/gosleigh/pkg/address"
	"github.com/knewstimek/gosleigh/pkg/analysis"
	"github.com/knewstimek/gosleigh/pkg/bridge"
	"github.com/knewstimek/gosleigh/pkg/decomp"
	"github.com/knewstimek/gosleigh/pkg/ext/branchassume"
	"github.com/knewstimek/gosleigh/pkg/loader"
	"github.com/knewstimek/gosleigh/pkg/pcode"
	"github.com/knewstimek/gosleigh/pkg/specs"
	"golang.org/x/arch/x86/x86asm"
)

// DecompileWorkerArg is the hidden subcommand that turns this executable into
// a one-shot decompile worker. The MCP server re-executes itself with it
// (same binary, no extra file to ship) because the decompiler engine cannot
// be cancelled and can grow without bound on some functions: in a child
// process a timeout or memory blow-up kills only the worker.
const DecompileWorkerArg = "__decompile-worker"

// decompileRequest is the worker's stdin: one JSON object.
type decompileRequest struct {
	Profile  bool   `json:"profile,omitempty"`
	Progress bool   `json:"progress,omitempty"`
	Path     string `json:"path"`
	// PDBPath overrides where the PE's PDB is looked for; "none" disables it.
	PDBPath      string   `json:"pdb_path,omitempty"`
	PDBForce     bool     `json:"pdb_force,omitempty"` // load PDBPath despite a GUID mismatch
	IL2CPPScript string   `json:"il2cpp_script,omitempty"`
	Targets      []string `json:"targets"`
	ListStarts   bool     `json:"list_starts,omitempty"`
	// AssumeBranches fixes conditional branches by address ("taken" or
	// "fallthrough"); it changes only the flow, not the loaded binary.
	AssumeBranches map[uint64]string `json:"assume_branches,omitempty"`
	// NoReturnVerify keeps a callee returning when its own flow reaches a
	// ret, overriding Ghidra's call-site vote (see discoverNoReturn).
	NoReturnVerify  bool          `json:"noreturn_verify,omitempty"`
	MaxInstructions int           `json:"max_instructions,omitempty"`
	Query           *decomp.Query `json:"query,omitempty"`
	MemLimitMB      int           `json:"mem_limit_mb"`
}

// decompileLine is one JSON line of worker stdout. Lines are written as each
// step finishes, so the server keeps the results of the functions that
// completed before a timeout or a kill.
type decompileLine struct {
	StageUS    map[string]int64 `json:"stage_us,omitempty"`
	SessionHit bool             `json:"session_hit,omitempty"`
	Kind       string           `json:"kind"` // "load", "result", "fatal" or "done" (end of a request)

	// load
	Format        string   `json:"format,omitempty"`
	Spec          string   `json:"spec,omitempty"`
	KnownStarts   int      `json:"known_starts,omitempty"`
	NamedStarts   int      `json:"named_starts,omitempty"`
	Imports       int      `json:"imports,omitempty"`
	LoadSecs      float64  `json:"load_secs,omitempty"`
	HostTracked   string   `json:"tracked,omitempty"`
	PDB           string   `json:"pdb,omitempty"`      // PDB used
	PDBNote       string   `json:"pdb_note,omitempty"` // why no PDB was used, or a forced-load warning
	Reused        bool     `json:"reused,omitempty"`   // the binary was already loaded
	IL2CPPScript  string   `json:"il2cpp_script,omitempty"`
	IL2CPPLocked  int      `json:"il2cpp_locked,omitempty"`
	IL2CPPSkipped int      `json:"il2cpp_skipped,omitempty"`
	IL2CPPNote    string   `json:"il2cpp_note,omitempty"`
	Starts        []string `json:"starts,omitempty"`

	// result (and fatal: the target that was running)
	Target      string               `json:"target,omitempty"`
	Entry       uint64               `json:"entry,omitempty"`
	Name        string               `json:"name,omitempty"`
	Note        string               `json:"note,omitempty"`
	C           string               `json:"c,omitempty"`
	Types       string               `json:"types,omitempty"` // definitions of the debug types C names
	Warnings    []string             `json:"warnings,omitempty"`
	ErrorKind   string               `json:"error_kind,omitempty"` // input, load, engine, flow, panic, memory
	FailedStage string               `json:"failed_stage,omitempty"`
	Partial     *decomp.BuildPreview `json:"partial,omitempty"`
	Inspection  *decomp.Inspection   `json:"inspection,omitempty"`
	// Assumed are the assume_branches addresses applied in this function.
	Assumed []uint64 `json:"assumed,omitempty"`
	// Bounded is the .pdata extent the flow was limited to after the
	// unbounded flow ran away.
	Bounded [][2]uint64 `json:"bounded,omitempty"`
	Error   string      `json:"error,omitempty"`
	Secs    float64     `json:"secs,omitempty"`
}

// RunDecompileWorker serves decompileRequests, one JSON value each, from in
// until it closes, writing decompileLines to out; each request's lines end
// with a "done" line. A binary stays loaded while the following requests
// name it, so a client decompiling function after function pays the load
// once. It returns the process exit code.
func RunDecompileWorker(in io.Reader, out io.Writer) int {
	var mu sync.Mutex
	enc := json.NewEncoder(out)
	emit := func(l decompileLine) {
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(l)
	}

	dec := json.NewDecoder(in)
	var current atomic.Value // target being decompiled, for the memory report
	current.Store("")
	var t *decompileTarget
	var workerMB int
	var loaded, loadNote string // what t was loaded from
	var loadLine decompileLine
	var pdbFile, pdbID string
	watching := false
	for {
		var req decompileRequest
		if err := dec.Decode(&req); err != nil {
			if err == io.EOF {
				return 0
			}
			emit(decompileLine{Kind: "fatal", ErrorKind: "input", Error: "bad worker request: " + err.Error()})
			return 2
		}
		if !watching {
			watching = true
			if req.MemLimitMB <= 0 {
				req.MemLimitMB = decompileMemLimitMB
			}
			workerMB = req.MemLimitMB
			limit := uint64(req.MemLimitMB) << 20
			// The soft limit makes the GC work harder near the cap; the
			// watchdog is the hard stop, because a runaway rule loop keeps
			// allocating live memory the GC cannot free.
			debug.SetMemoryLimit(int64(limit))
			go func(mb int) {
				var ms runtime.MemStats
				for range time.Tick(200 * time.Millisecond) {
					runtime.ReadMemStats(&ms)
					if ms.HeapAlloc > limit {
						emit(decompileLine{Kind: "fatal", ErrorKind: "memory", Target: current.Load().(string),
							Error: fmt.Sprintf("decompiler heap reached %d MB (limit %d MB)", ms.HeapAlloc>>20, mb)})
						os.Exit(3)
					}
				}
			}(req.MemLimitMB)
		}
		if key := workerKey(req); t == nil || key != loaded || pdbFile != "" && fileIdentity(pdbFile) != pdbID {
			t = nil
			runtime.GC() // let the previous binary go before loading the next
			start := time.Now()
			nt, err := loadDecompileTargetWithIL2CPP(req.Path, req.PDBPath, req.PDBForce, req.IL2CPPScript)
			if err != nil {
				emit(decompileLine{Kind: "fatal", ErrorKind: "load", Error: err.Error()})
				emit(decompileLine{Kind: "done"})
				continue
			}
			t, loaded, loadNote = nt, key, ""
			t.workerMB = workerMB
			pdbFile, pdbID = "", ""
			if pi, ok := t.host.debug.(*pdbInfo); ok && pi != nil {
				pdbFile, pdbID = pi.path, fileIdentity(pi.path)
			}
			loadLine = decompileLine{Kind: "load", Format: t.format, Spec: t.spec, KnownStarts: len(t.host.funcs),
				NamedStarts: t.host.named, Imports: len(t.host.imports), HostTracked: t.trackedDesc,
				PDB: t.pdb, PDBNote: t.pdbNote, LoadSecs: time.Since(start).Seconds()}
			if src := t.host.il2cpp; src != nil {
				loadLine.IL2CPPScript, loadLine.IL2CPPLocked, loadLine.IL2CPPSkipped = src.path, src.locked, src.skipped
				loadLine.IL2CPPNote = src.note
			}
		} else {
			loadNote = "reused"
		}
		l := loadLine
		if loadNote != "" {
			l.LoadSecs, l.Reused = 0, true
		}
		emit(l)
		if req.ListStarts {
			starts := make([]string, len(t.host.starts))
			for i, va := range t.host.starts {
				starts[i] = fmt.Sprintf("0x%x", va)
			}
			emit(decompileLine{Kind: "starts", Starts: starts})
			emit(decompileLine{Kind: "done"})
			continue
		}
		assume := assumeDirections(req.AssumeBranches)
		t.useNoReturnVerify(req.NoReturnVerify)
		for _, target := range req.Targets {
			current.Store(target)
			if req.Progress {
				t.progress = func(stage string, p *decomp.BuildPreview) {
					emit(decompileLine{Kind: "progress", Target: target, FailedStage: stage, Partial: p})
				}
				t.progress("resolve", nil)
			}
			emit(t.runTarget(target, req, assume))
			t.progress = nil
		}
		current.Store("")
		emit(decompileLine{Kind: "done"})
	}
}

// decompileTarget is a loaded binary ready to decompile.
type decompileTarget struct {
	workerMB    int
	links       *decomp.FlowSession
	largeEntry  uint64
	largeKnown  bool
	progress    func(string, *decomp.BuildPreview)
	flow        *decomp.FlowSession
	flowEntry   uint64
	prog        *decomp.Program
	host        *decompHost
	format      string
	spec        string
	tracked     map[string]uint64
	trackedDesc string
	golang      bool   // built by the Go toolchain
	fileID      string // path, size and mtime, for the analysis cache
	pdb         string // PDB whose names are applied
	pdbNote     string // why no PDB is applied (empty when none was expected)
	is64        bool
	exec        []execBytes
	// containing returns the start of the function that contains va when the
	// binary describes function extents exactly (x64 PE .pdata).
	containing func(va uint64) (uint64, bool)
	// frame is a function's prologue frame from x64 PE unwind info.
	frame func(entry uint64) (prologueFrame, bool)
	// extent is a function's exact address ranges from x64 PE .pdata (its
	// own range plus chained fragments), nil when unknown.
	extent func(entry uint64) [][2]uint64
	// Non-returning function sets: the known seed, Ghidra's discovery, and
	// the discovery with noreturn_verify (nil until first requested).
	noRetSeed, noRetGhidra, noRetVerified map[uint64]bool
	noRetVerify                           bool // the host uses noRetVerified
	// enhanced is Gosleigh's preset of extensions measured not to change any
	// function Ghidra decompiles correctly; one per program, since it caches
	// callee analysis across the functions decompiled.
	enhanced *analysis.Enhanced
}

// decompile decompiles one target. ghidraFormat selects Ghidra's exact
// layout, which only the golden measurement needs.
func (t *decompileTarget) decompile(target string, maxInstr int, ghidraFormat bool) decompileLine {
	return t.decompileAssuming(target, maxInstr, ghidraFormat, nil, nil)
}

// decompileAssuming is decompile with conditional branches fixed to one
// direction (assume_branches; Gosleigh's branchassume extension). The
// directions are the caller's knowledge -- typically a runtime trace of an
// obfuscated function -- since static analysis cannot tell an opaque
// predicate in obfuscator-made code from a real branch with certainty.
func (t *decompileTarget) decompileAssuming(target string, maxInstr int, ghidraFormat bool, assume map[uint64]branchassume.Direction, q *decomp.Query) decompileLine {
	automatic := maxInstr == 0
	if automatic && t.largeKnown && len(assume) == 0 {
		if entry, _, err := t.resolve(target); err == nil && entry == t.largeEntry {
			maxInstr = 100_000
		}
	}
	line := t.decompileAttempt(target, maxInstr, ghidraFormat, assume, q, automatic)
	if maxInstr == 0 && line.ErrorKind == "flow" {
		// Preserve the normal bounded retry and any explicit caller limit.
		retry := t.decompileAttempt(target, 100_000, ghidraFormat, assume, q, true)
		if retry.Error == "" && len(assume) == 0 && len(retry.Bounded) == 0 {
			t.largeKnown, t.largeEntry = true, retry.Entry
		}
		retry.Secs += line.Secs
		return retry
	}
	return line
}

func (t *decompileTarget) decompileAttempt(target string, maxInstr int, ghidraFormat bool, assume map[uint64]branchassume.Direction, q *decomp.Query, automatic bool) decompileLine {
	line := decompileLine{Kind: "result", Target: target}
	entry, note, err := t.resolve(target)
	if err != nil {
		line.ErrorKind, line.Error, line.FailedStage = "input", err.Error(), "resolve"
		return line
	}
	line.Entry, line.Note = entry, note
	cacheable := q != nil && q.View == "dataflow" && automatic && len(assume) == 0 && !ghidraFormat
	if !cacheable || t.flowEntry != entry {
		t.flow, t.links = nil, nil
	}
	start := time.Now()
	_, short := displayParts(t.host.funcs[entry])
	localNames, localTypes := t.hostLocals(entry)
	overrides := tailCallOverrides(t, entry)
	// A fresh hook per attempt: it records which branches the flow reached.
	var assumed *branchassume.Hook
	newHooks := func() []bridge.InstructionHook {
		if len(assume) == 0 {
			return nil
		}
		assumed = branchassume.New(assume)
		for a := range assume {
			assumed.SetReason(a, "assume_branches, not analysis")
		}
		return []bridge.InstructionHook{assumed}
	}
	fn := decomp.Function{
		OnStage:          t.progress,
		InstructionHooks: newHooks(),
		Entry:            entry,
		Name:             short,
		DisplayName:      ghidraName(t.host.funcs[entry]),
		MaxInstructions:  maxInstr,
		Host:             t.host,
		FlowOverrides:    overrides,
		HostLocals:       localNames,
		HostLocalTypes:   localTypes,
		TrackedRegs:      t.tracked,
		GhidraFormat:     ghidraFormat,
	}
	t.enhanced.Apply(&fn)
	run := func() (*decomp.Result, error) {
		if q == nil {
			return t.prog.Decompile(fn)
		}
		var report *decomp.Inspection
		var e error
		if cacheable && len(fn.FlowBounds) == 0 {
			slot, prepare := &t.flow, t.prog.PrepareFlow
			if !q.InitialFlow() {
				slot, prepare = &t.links, t.prog.PrepareLinks
			}
			session := *slot
			t.flow, t.links = nil, nil
			line.SessionHit = session != nil
			if session == nil {
				session, e = prepare(fn)
				if e != nil {
					return nil, e
				}
			}
			if t.progress != nil {
				t.progress("query", session.Preview())
			}
			report, e = session.Inspect(*q)
			if e == nil && retainFlow(t.workerMB, heapObjects()) {
				*slot, t.flowEntry = session, entry
			}
		} else {
			report, e = t.prog.Inspect(fn, *q)
		}
		if e != nil {
			return nil, e
		}
		line.Inspection = report
		warnings := report.Warnings
		report.Warnings = nil
		return &decomp.Result{Warnings: warnings}, nil
	}
	res, err := run()
	// A runaway flow (junk bytes behind opaque predicates) is retried inside
	// the function's exact .pdata extent: x64 unwinding requires a function's
	// code to lie in its own .pdata ranges, so flow leaving them is not this
	// function's code -- tail jumps to other functions are already calls. The
	// exits end in halt_missing() with Ghidra's out-of-bounds warning, and the
	// rest of the function prints. Functions that decompile unbounded keep
	// Ghidra's whole-space flow.
	if errors.Is(err, bridge.ErrTooManyInstructions) && t.extent != nil {
		if ext := t.extent(entry); len(ext) != 0 {
			for _, r := range ext {
				fn.FlowBounds = append(fn.FlowBounds, bridge.AddrRange{Lo: r[0], Hi: r[1]})
			}
			first := assumed
			fn.InstructionHooks = newHooks()
			if bres, berr := run(); berr == nil || !errors.Is(berr, bridge.ErrTooManyInstructions) {
				res, err, line.Bounded = bres, berr, ext
			} else {
				assumed = first // report the attempt whose error is returned
			}
		}
	}
	line.Secs = time.Since(start).Seconds()
	if assumed != nil {
		unapplied := map[uint64]bool{}
		for _, a := range assumed.Unapplied() {
			unapplied[a] = true
		}
		for a := range assume {
			if !unapplied[a] {
				line.Assumed = append(line.Assumed, a)
			}
		}
		sort.Slice(line.Assumed, func(i, j int) bool { return line.Assumed[i] < line.Assumed[j] })
	}
	if err != nil {
		line.ErrorKind = "engine"
		var failure *decomp.Failure
		if errors.As(err, &failure) {
			line.FailedStage, line.Partial = failure.Stage, failure.Partial
		}
		msg := err.Error()
		if errors.Is(err, bridge.ErrTooManyInstructions) {
			line.ErrorKind = "flow"
		}
		if errors.Is(err, decomp.ErrPanic) {
			line.ErrorKind = "panic"
			if os.Getenv("AGENT_TOOL_DECOMPILE_STACK") == "" {
				msg, _, _ = strings.Cut(msg, "\n") // drop the stack trace
			}
		}
		line.Error = msg
		return line
	}
	line.Name = t.host.nameOf(entry)
	line.C, line.Warnings = res.C, res.Warnings
	if w := t.votedNoReturnWarning(overrides); w != "" {
		line.Warnings = append(line.Warnings, w)
	}
	if !ghidraFormat && q == nil {
		line.C = stripTypeDefinitions(line.C)
		if t.host.debug != nil {
			line.Types = typeSection(t.host.debug, line.C)
		}
	}
	return line
}

// votedNoReturnWarning names the callees this function's flow stopped at
// only because their call sites voted them non-returning although their own
// code reaches a ret -- the cases noreturn_verify changes. Empty when
// verify is already on or there are none.
func (t *decompileTarget) votedNoReturnWarning(overrides map[uint64]string) string {
	if t.noRetVerify {
		return ""
	}
	mode := 32
	if t.is64 {
		mode = 64
	}
	var names []string
	seen := map[uint64]bool{}
	for va := range overrides {
		code, ok := t.codeAt(va)
		if !ok {
			continue
		}
		inst, err := x86asm.Decode(code, mode)
		if err != nil || inst.Op != x86asm.CALL {
			continue
		}
		target, direct := directTarget(inst, va+uint64(inst.Len))
		if !direct || seen[target] || t.noRetSeed[target] || !t.host.noRet[target] {
			continue
		}
		seen[target] = true
		if t.reachesReturn(target, t.noRetSeed) {
			names = append(names, fmt.Sprintf("%s (0x%x)", t.host.nameOf(target), target))
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return "flow stops after calls to " + strings.Join(names, ", ") +
		": treated as non-returning because 3+ call sites in the binary look so (Ghidra's rule), yet the callee's code reaches a ret. If the C ends too early there, retry with noreturn_verify=true"
}

// stripTypeDefinitions drops the one-line struct/union/enum definitions the
// core prints ahead of a function. With PDB types they cover every class
// reachable from the parameters -- often dozens of large C++ types -- and
// carry no member offsets; typeSection prints the types the C names instead.
func stripTypeDefinitions(c string) string {
	lines := strings.Split(c, "\n")
	i := 0
	for ; i < len(lines); i++ {
		l := lines[i]
		if l == "" {
			continue
		}
		if (strings.HasPrefix(l, "struct ") || strings.HasPrefix(l, "union ") || strings.HasPrefix(l, "enum ") ||
			strings.HasPrefix(l, "typedef ")) && strings.HasSuffix(l, "}") {
			continue
		}
		break
	}
	return strings.Join(lines[i:], "\n")
}

// hostLocals are the debug-info names and types of the function's stack
// variables, nil when there are none.
func (t *decompileTarget) hostLocals(entry uint64) (map[int64]string, map[int64]*pcode.HostTypeDesc) {
	if !pdbLocalNames || t.host.debug == nil {
		return nil, nil
	}
	fb := frameBase{is64: t.is64}
	if t.frame != nil {
		if fr, ok := t.frame(entry); ok {
			fb.rsp, fb.rspOK = fr.rsp, true
			fb.fp, fb.fpOK = fr.fp, fr.fpReg == 5 // RBP
		}
	}
	vars := t.host.debug.locals(entry, fb)
	if len(vars) == 0 {
		return nil, nil
	}
	names := make(map[int64]string, len(vars))
	var types map[int64]*pcode.HostTypeDesc
	for off, v := range vars {
		names[off] = v.name
		if v.typ != nil && pdbLocalTypes {
			if types == nil {
				types = map[int64]*pcode.HostTypeDesc{}
			}
			types[off] = v.typ
		}
	}
	return names, types
}

// resolve turns a target (hex address or symbol name) into a function entry.
// Decompiling from the middle of a function produces plausible-looking
// garbage, so an address inside a function with an exactly known extent is
// moved to its start, and any other unknown start is flagged in the note.
func (t *decompileTarget) resolve(target string) (uint64, string, error) {
	va, err := parseHexAddr(target)
	if err != nil {
		matches, similar := t.host.lookupName(target)
		switch {
		case len(matches) == 1:
			return matches[0], "", nil
		case len(matches) > 1:
			return 0, "", fmt.Errorf("%q names %d functions (overloads or several classes); pass one address: %s", target, len(matches), t.host.describe(matches, 12))
		}
		msg := fmt.Sprintf("%q is neither a hex address nor a function name in this file (names come from PE exports, the matching PDB, DWARF and ELF symbol tables)", target)
		if len(similar) > 0 {
			msg += "; similar: " + t.host.describe(similar, 12)
		} else {
			msg += "; pass va as hex, e.g. 0x140001000"
		}
		return 0, "", errors.New(msg)
	}
	if !t.inExec(va) {
		return 0, "", fmt.Errorf("0x%x is not inside an executable section; check the address with analyze pe_info/elf_info", va)
	}
	if _, ok := t.host.funcs[va]; ok {
		return va, "", nil
	}
	if t.containing != nil {
		if begin, ok := t.containing(va); ok && begin != va {
			return begin, fmt.Sprintf("0x%x is inside the function starting at 0x%x (.pdata); decompiled that function", va, begin), nil
		}
	}
	note := fmt.Sprintf("0x%x is not a known function start", va)
	if prev, ok := t.host.precedingStart(va); ok {
		note += fmt.Sprintf(" (nearest known start before it: 0x%x)", prev)
	}
	note += "; the output is only meaningful if it really is an entry point -- confirm with analyze function_at"
	return va, note, nil
}

func (t *decompileTarget) inExec(va uint64) bool {
	_, ok := t.codeAt(va)
	return ok
}

// execBytes is one executable section at its virtual address, with its
// switch-table resolver (x86 PE only; nil otherwise).
type execBytes struct {
	vma  uint64
	data []byte
	jt   jtResolver
}

// loadDecompileTarget maps the binary, picks the embedded spec and builds the
// host symbol scope from what the file itself records.
func loadDecompileTarget(path, pdbPath string, pdbForce bool) (*decompileTarget, error) {
	return loadDecompileTargetWithIL2CPP(path, pdbPath, pdbForce, "")
}

func loadDecompileTargetWithIL2CPP(path, pdbPath string, pdbForce bool, script string) (*decompileTarget, error) {
	bin, err := cgOpenBinaryPDB(path, false)
	if err != nil {
		return nil, fmt.Errorf("%v; decompile supports x86/x64 PE and ELF", err)
	}
	defer bin.closer()
	if bin.arch != "x86" && bin.arch != "x64" {
		return nil, fmt.Errorf("decompile supports x86 and x64 only, this %s binary is %s; use analyze disassemble instead", bin.format, bin.arch)
	}
	bits := 32
	if bin.is64 {
		bits = 64
	}

	t := &decompileTarget{format: bin.format + " " + bin.arch, fileID: fileIdentity(path)}
	var sections []decomp.Section
	compiler := specs.CompilerGCC
	var host *decompHost
	switch bin.format {
	case "PE":
		compiler = specs.CompilerWindows
		f, err := pe.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		// Same mapping the decompiler's golden measurement uses: raw section
		// data at ImageBase + VirtualAddress.
		secs, err := loader.LoadPESections(path)
		if err != nil {
			return nil, err
		}
		for _, s := range secs {
			sections = append(sections, decomp.Section{Name: s.Name, VMA: s.VMA, Data: s.Bytes, Exec: s.Exec})
		}
		var pd *pdataIndex
		if bits == 64 {
			if pd = loadPdata(f, bin.imageBase); pd != nil {
				t.containing = func(va uint64) (uint64, bool) { return pd.containing(bin.imageBase, va) }
				t.frame = func(entry uint64) (prologueFrame, bool) { return pd.frame(bin.imageBase, entry) }
				t.extent = func(entry uint64) [][2]uint64 { return pd.extent(bin.imageBase, entry) }
			}
		}
		host = newPEHost(f, bin, pd)
		for _, s := range f.Sections {
			const memRead, memWrite = 0x40000000, 0x80000000
			if s.Characteristics&memRead != 0 && s.Characteristics&memWrite == 0 {
				lo := bin.imageBase + uint64(s.VirtualAddress)
				host.roRanges = append(host.roRanges, [2]uint64{lo, lo + uint64(max(s.VirtualSize, s.Size))})
			}
		}
		if pdbPath != "none" {
			var pi *pdbInfo
			pi, t.pdbNote = openPDBInfo(path, pdbPath, pdbForce, f, bin.imageBase, bin.is64)
			if pi != nil {
				t.pdb, host.debug = pi.path, pi
				host.addNames(pi.functionNames(), bin)
			}
		}
		// Images built by MinGW or Go carry DWARF instead of a PDB.
		if host.debug == nil {
			if dd, err := f.DWARF(); err == nil {
				t.useDWARF(host, dd, bin)
			}
		}
		// The segment bases Ghidra's PE loader sets for every function (FS for
		// x86 TEB access, GS for x64); observed in Ghidra 12 decompiler requests
		// for MSVC images. Without them fs:[0]/gs:[0x30] become unresolved
		// register reads.
		if bits == 32 {
			t.tracked = map[string]uint64{"FS_OFFSET": 0xffdff000}
			t.trackedDesc = "FS_OFFSET=0xffdff000"
		} else {
			t.tracked = map[string]uint64{"GS_OFFSET": 0xff00000000}
			t.trackedDesc = "GS_OFFSET=0xff00000000"
		}
	case "ELF":
		f, err := elf.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		for _, s := range f.Sections {
			if s.Flags&elf.SHF_ALLOC == 0 || s.Type == elf.SHT_NOBITS || s.Size == 0 {
				continue
			}
			data, err := s.Data()
			if err != nil {
				continue
			}
			sections = append(sections, decomp.Section{Name: s.Name, VMA: s.Addr, Data: data, Exec: s.Flags&elf.SHF_EXECINSTR != 0})
		}
		host = newELFHost(bin)
		if dd, err := f.DWARF(); err == nil {
			t.useDWARF(host, dd, bin)
		}
		for _, s := range f.Sections {
			if s.Flags&elf.SHF_ALLOC != 0 && s.Flags&elf.SHF_WRITE == 0 && s.Size > 0 {
				host.roRanges = append(host.roRanges, [2]uint64{s.Addr, s.Addr + s.Size})
			}
		}
	default:
		return nil, fmt.Errorf("decompile supports PE and ELF, not %s", bin.format)
	}
	t.is64 = bin.is64
	if host.debug == nil && bin.format == "PE" && bin.is64 {
		if host.il2cpp, err = loadIL2CPPPrototypes(path, script, bin); err != nil {
			return nil, err
		}
	} else if host.debug == nil && script != "" && script != "none" {
		return nil, fmt.Errorf("il2cpp_script currently requires a Windows x64 PE image")
	}
	if !bin.is64 {
		host.bin32 = bin
	}
	var tables []tableSection
	if bin.format == "PE" {
		for _, s := range sections {
			tables = append(tables, tableSection{rva: uint32(s.VMA - bin.imageBase), data: s.Data})
		}
	}
	for _, s := range bin.execSections {
		e := execBytes{vma: bin.imageBase + uint64(s.rva), data: s.data}
		if tables != nil {
			e.jt = makeJumpTableResolver(tables, s.data, s.rva, bin.imageBase)
		}
		t.exec = append(t.exec, e)
	}

	// Go-built code passes arguments in its own register ABI; Ghidra
	// decompiles such binaries with its golang compiler spec.
	if isGoBinary(sections) {
		compiler, t.golang = specs.CompilerGolang, true
		if di, ok := host.debug.(*dwarfInfo); ok && !t.is64 {
			di.goStackResults = true
		}
	}
	spec, err := specs.X86(bits, compiler)
	if err != nil {
		return nil, err
	}
	// Gosleigh shares Section.Data across engines. Keep these bytes immutable
	// for the Program lifetime; a changed binary must load a new Program.
	if t.prog, err = decomp.Load(spec, sections); err != nil {
		return nil, err
	}
	t.enhanced = analysis.NewEnhanced(t.prog)
	t.spec, t.host = spec.ID, host
	t.findNoReturn()
	return t, nil
}

// useDWARF makes the image's DWARF the host's debug information.
func (t *decompileTarget) useDWARF(h *decompHost, d *dwarf.Data, bin *cgBinary) {
	ps := int32(4)
	if bin.is64 {
		ps = 8
	}
	di := loadDWARFInfo("DWARF (embedded)", d, ps)
	if len(di.funcs) == 0 && len(di.data) == 0 {
		return
	}
	t.pdb, h.debug = di.src, di
	h.addNames(di.functionNames(), bin)
}

// isGoBinary reports Go toolchain output: ELF section names, or the build
// information record Go places in every executable (0xFF " Go buildinf:").
func isGoBinary(sections []decomp.Section) bool {
	for _, s := range sections {
		switch s.Name {
		case ".go.buildinfo", ".gopclntab", ".gosymtab":
			return true
		}
	}
	magic := []byte("\xff Go buildinf:")
	for _, s := range sections {
		n := min(len(s.Data), 1<<20)
		if bytes.Contains(s.Data[:n], magic) {
			return true
		}
	}
	return false
}

// findNoReturn marks non-returning functions and import slots: known names
// (Ghidra's lists), the PDB's no-return flags, then discovery from call
// sites.
func (t *decompileTarget) findNoReturn() {
	h := t.host
	elf := strings.HasPrefix(t.format, "ELF")
	seed := map[uint64]bool{}
	for va, name := range h.funcs {
		if name != "" && knownNoReturn(name, elf, t.golang) {
			seed[va] = true
		}
	}
	if h.debug != nil {
		for _, va := range h.debug.noReturn() {
			seed[va] = true
		}
	}
	h.noRetImports = map[uint64]bool{}
	for va, name := range h.imports {
		if knownNoReturn(name, elf, t.golang) {
			h.noRetImports[va] = true
		}
	}
	h.noRet = t.discoverNoReturn(seed, false)
	t.noRetSeed, t.noRetGhidra = seed, h.noRet
}

// useNoReturnVerify switches the host between Ghidra's non-returning set and
// the one that also requires a callee to have no reachable ret (computed on
// first use; the call sites are already cached).
func (t *decompileTarget) useNoReturnVerify(on bool) {
	if t.noRetVerify != on {
		t.flow, t.links, t.largeKnown = nil, nil, false
	}
	t.noRetVerify = on
	if !on {
		t.host.noRet = t.noRetGhidra
		return
	}
	if t.noRetVerified == nil {
		t.noRetVerified = t.discoverNoReturn(t.noRetSeed, true)
	}
	t.host.noRet = t.noRetVerified
}

// decompHost answers the decompiler core's symbol queries from the binary's
// own records: known function starts (.pdata, exports, symbol tables, call
// targets, the entry point), import address table slots, read-only
// sections and, with a matching PDB, function prototypes and global data.
// Without debug information, optional IL2CPP prototypes precede inference.
type decompHost struct {
	funcs    map[uint64]string // function entry -> recorded name ("" = unnamed)
	starts   []uint64          // sorted keys of funcs
	imports  map[uint64]string // import slot address -> imported name
	named    int
	debug    debugSource       // PDB or DWARF; nil without debug information
	il2cpp   *il2cppPrototypes // prototypes only; never replaces names or debug info
	roRanges [][2]uint64       // non-writable sections
	// noRet are functions that never return (known names, PDB flags,
	// discovered from call sites); noRetImports the import slots of
	// non-returning library functions.
	noRet        map[uint64]bool
	noRetImports map[uint64]bool
	// bin32 walks a 32-bit callee to its ret N for the purge; nil for x64,
	// whose callees never pop arguments.
	bin32 *cgBinary
	purge sync.Map // entry -> extrapop (int32), 32-bit only
}

// addNames takes PDB function names and entries. A PDB entry is a real
// function even where the file's own records missed it, so it also becomes a
// known start (better callee names and tail-call detection).
func (h *decompHost) addNames(names map[uint64]string, bin *cgBinary) {
	for va, name := range names {
		if va < bin.imageBase || va-bin.imageBase > 0xffffffff || !isInExecSection(bin.execSections, uint32(va-bin.imageBase)) {
			continue
		}
		h.funcs[va] = name
	}
	h.finish()
}

func (h *decompHost) finish() {
	h.named = 0
	h.starts = make([]uint64, 0, len(h.funcs))
	for va, n := range h.funcs {
		h.starts = append(h.starts, va)
		if n != "" {
			h.named++
		}
	}
	sort.Slice(h.starts, func(i, j int) bool { return h.starts[i] < h.starts[j] })
}

// nameOf is the name Ghidra would show: the symbol, else FUN_<entry>.
func (h *decompHost) nameOf(va uint64) string {
	if n := h.funcs[va]; n != "" {
		return ghidraName(n)
	}
	return fmt.Sprintf("FUN_%08x", va)
}

func (h *decompHost) QueryFunction(a address.Address) (pcode.HostFunction, bool) {
	raw, ok := h.funcs[a.Offset]
	var il2cpp *pcode.HostFunction
	if h.debug == nil {
		il2cpp = h.il2cpp.prototype(a.Offset)
		ok = ok || il2cpp != nil
	}
	if !ok {
		// The import slot of a non-returning library function stands for that
		// function, as Ghidra's host answers for an external reference: the
		// core turns the indirect call into a direct call to the slot and must
		// still know the callee does not return. Other slots stay unanswered.
		if h.noRetImports[a.Offset] {
			return pcode.HostFunction{Name: h.imports[a.Offset], ExtraPop: pcode.ExtrapopUnknown, NoReturn: true}, true
		}
		return pcode.HostFunction{}, false
	}
	hf := pcode.HostFunction{ExtraPop: pcode.ExtrapopUnknown}
	if h.debug != nil {
		if p := h.debug.prototype(a.Offset); p != nil {
			hf = *p
		}
	} else if il2cpp != nil {
		hf = *il2cpp
	}
	if hf.ExtraPop == pcode.ExtrapopUnknown {
		hf.ExtraPop = h.extraPop(a.Offset)
	}
	hf.Name = h.nameOf(a.Offset)
	hf.Namespace, _ = displayParts(raw)
	if h.noRet[a.Offset] {
		hf.NoReturn = true
	}
	return hf, true
}

// extraPop is how far a call to the function at va moves the stack pointer:
// the return address plus the bytes the callee pops (Ghidra's analyzed
// purge + stackshift, which its host sends for every known function). An
// unknown answer leaves the core to treat the call as unrestored when the
// default model has a fixed extrapop (x64, x86 gcc): every later stack
// access then drifts by the return address -- RSP-8 stores, inflated frame
// offsets, stack arguments read as locals. x64 callees never pop
// arguments, so the answer is the return address alone. A 32-bit callee's
// is read from its ret N; one with no reachable ret stays unknown, which
// the x86 Windows default (__stdcall, extrapop unknown) solves per call.
func (h *decompHost) extraPop(va uint64) int32 {
	if h.bin32 == nil {
		return 8
	}
	if v, ok := h.purge.Load(va); ok {
		return v.(int32)
	}
	ep := int32(pcode.ExtrapopUnknown)
	if va >= h.bin32.imageBase && va-h.bin32.imageBase <= 0xffffffff {
		if n, _, ok := h.bin32.walkRet(uint32(va - h.bin32.imageBase)); ok {
			ep = 4 + int32(n)
		}
	}
	h.purge.Store(va, ep)
	return ep
}

func (h *decompHost) QueryExternalRef(a address.Address) (string, bool) {
	n, ok := h.imports[a.Offset]
	return n, ok
}

// lookupName finds the functions name stands for, in order of preference:
// the exact (or display) name, a qualified name ending in it at a scope
// boundary (Rect::area for geo::Rect::area, area alone), then the same
// ignoring case. Several matches at the first tier that has any are all
// returned -- overloads share a name and picking one silently decompiles
// the wrong function. With no match, similar holds names containing it.
func (h *decompHost) lookupName(name string) (matches, similar []uint64) {
	name = strings.TrimSpace(name)
	lower := strings.ToLower(name)
	suffix := func(n, s string) bool {
		return strings.HasSuffix(n, "::"+s) || strings.HasSuffix(n, "."+s)
	}
	var tiers [4][]uint64
	var near []uint64
	defer func() {
		if len(matches) == 0 && len(similar) == 0 {
			similar = near // a typo: TakeDamge for TakeDamage
		}
	}()
	for _, va := range h.starts {
		n := h.funcs[va]
		if n == "" {
			continue
		}
		g := ghidraName(n)
		nl, gl := strings.ToLower(n), strings.ToLower(g)
		switch {
		case n == name || g == name:
			tiers[0] = append(tiers[0], va)
		case suffix(n, name) || suffix(g, name):
			tiers[1] = append(tiers[1], va)
		case nl == lower || gl == lower:
			tiers[2] = append(tiers[2], va)
		case suffix(nl, lower) || suffix(gl, lower):
			tiers[3] = append(tiers[3], va)
		default:
			if len(lower) >= 3 && strings.Contains(gl, lower) && len(similar) < 12 {
				similar = append(similar, va)
			} else if len(near) < 12 && len(lower) >= 4 {
				if _, short := splitQualified(gl); nearName(short, lower[strings.LastIndex(lower, ":")+1:]) {
					near = append(near, va)
				}
			}
		}
	}
	for _, t := range tiers {
		if len(t) > 0 {
			return t, nil
		}
	}
	return nil, similar
}

// describe lists functions as "name @ 0xaddr", at most n of them.
func (h *decompHost) describe(vas []uint64, n int) string {
	parts := make([]string, 0, min(len(vas), n)+1)
	for i, va := range vas {
		if i == n {
			parts = append(parts, fmt.Sprintf("... %d more", len(vas)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s @ 0x%x", h.nameOf(va), va))
	}
	return strings.Join(parts, ", ")
}

func (h *decompHost) precedingStart(va uint64) (uint64, bool) {
	i := sort.Search(len(h.starts), func(i int) bool { return h.starts[i] > va })
	if i == 0 {
		return 0, false
	}
	return h.starts[i-1], true
}

func newPEHost(f *pe.File, bin *cgBinary, pd *pdataIndex) *decompHost {
	h := &decompHost{funcs: map[uint64]string{}, imports: map[uint64]string{}}
	exports := map[uint64]bool{}
	for _, e := range parseExports(f) {
		if !e.forwarder {
			exports[bin.imageBase+uint64(e.rva)] = true
		}
	}
	starts := make([]uint32, 0, len(bin.funcTable)+len(bin.innerStarts))
	for _, fr := range bin.funcTable {
		if !bin.layoutStarts[fr.begin] {
			starts = append(starts, fr.begin)
		}
	}
	for _, s := range append(starts, bin.innerStarts...) {
		if pd != nil {
			if _, chained := pd.primary[s]; chained {
				continue // a function part, not a function
			}
		}
		h.funcs[bin.imageBase+uint64(s)] = ""
	}
	// peSymbolMap mixes export names (at code or, for exported variables, at
	// data) with import names (at IAT slots); only exports in code are starts.
	for va, name := range bin.symbols {
		if exports[va] {
			if isInExecSection(bin.execSections, uint32(va-bin.imageBase)) {
				h.funcs[va] = name
			}
		} else {
			h.imports[va] = name
		}
	}
	var entryRVA uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		entryRVA = oh.AddressOfEntryPoint
	case *pe.OptionalHeader64:
		entryRVA = oh.AddressOfEntryPoint
	}
	if entryRVA != 0 {
		if va := bin.imageBase + uint64(entryRVA); h.funcs[va] == "" {
			h.funcs[va] = "entry" // Ghidra's name for the PE entry point
		}
	}
	h.finish()
	return h
}

func newELFHost(bin *cgBinary) *decompHost {
	h := &decompHost{funcs: map[uint64]string{}, imports: map[uint64]string{}}
	for _, fr := range bin.funcTable {
		va := bin.imageBase + uint64(fr.begin)
		h.funcs[va] = bin.symbols[va]
	}
	h.finish()
	return h
}
