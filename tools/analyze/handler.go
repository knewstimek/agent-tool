package analyze

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultPEImportResults    = 500
	hardPEImportResults       = 100000
	defaultAnalyzeOutputChars = common.DefaultOutputChars
	hardAnalyzeOutputChars    = common.HardOutputChars
)

// AnalyzeInput defines parameters for the static binary analysis tool.
type AnalyzeInput struct {
	scope     storageScope
	Operation string `json:"operation" jsonschema:"Operation: disassemble, instruction_search, dataflow_search, ret_search, project, result_store, identify, pe_info, pe_read, elf_info, macho_info, strings, hexdump, pattern_search, entropy, bin_diff, resource_info, imphash, rich_header, overlay_detect, dwarf_info, xref, function_at, call_graph, follow_ptr, rtti_dump, struct_layout, vtable_scan, decompile, type_info, annotation_set, annotation_list, annotation_delete, annotation_batch, annotation_suggest,required"`
	FilePath  string `json:"file_path,omitempty" jsonschema:"Binary file path,required"`
	Path      string `json:"path,omitempty" jsonschema:"Alias for file_path"`

	OutputFormat  string `json:"output_format,omitempty" jsonschema:"Omit for existing output. json returns rows and a reusable result_id. Annotation operations keep their native JSON."`
	AddressFormat string `json:"address_format,omitempty" jsonschema:"JSON address fields: both (default), va or rva. File offsets stay separate."`
	ResultID      string `json:"result_id,omitempty" jsonschema:"Page saved JSON via result_offset or derive a new ID with result_options."`
	FromResult    string `json:"from_result,omitempty" jsonschema:"Reuse a saved JSON result on the same file. instruction_search and dataflow_search filter its functions; decompile takes up to 16 entries. pe_read takes one row per read. Other address operations take one row."`
	ResultIndex   int    `json:"result_index,omitempty" jsonschema:"Zero-based source row for from_result (default 0)."`

	sourceView *analysisView
	sourceIDs  []int
	view       *analysisView
	selection  map[uint64]bool

	// disassemble / function_at / follow_ptr parameters
	Ranges    []DisasmRange `json:"ranges,omitempty" jsonschema:"disassemble x86: 1-16 byte ranges (1 MiB total), each with offset or PE va/rva and length. Optional include/exclude regex and before context per range. Replaces top-level va/offset."`
	Offset    int           `json:"offset,omitempty" jsonschema:"Byte offset or per-function matching row for cfg, pcode and dataflow. Default: 0"`
	VA        string        `json:"va,omitempty" jsonschema:"Virtual address: hex (0x140001000) or a symbol name (export, import, PDB/DWARF function or global; name+0x10 adds an offset). For disassemble, function_at, call_graph, follow_ptr, rtti_dump, struct_layout, hexdump, dataflow_search. Preferred over offset+base_addr. For decompile: function entries, up to 16 comma-separated. For ret_search: hex image addresses, comma-separated, to decode from each."`
	Count     int           `json:"count,omitempty" jsonschema:"Rows per function for decompile_mode=cfg/pcode/dataflow (default 512, max 4096). Disassemble instructions or rows per range (50, max 1000), follow_ptr depth (4, max 10). ret_search instructions before terminator (6, max 10, with va 16, max 32). For large functions use stop_at_ret=true or resume at the reported va."`
	StopAtRet interface{}   `json:"stop_at_ret,omitempty" jsonschema:"Stop disassembly at function return (RET/RETF). Confirms boundary via INT3/NOP padding or new prologue. For disassemble only (default false)"`
	ShowBytes interface{}   `json:"show_bytes,omitempty" jsonschema:"disassemble: add each instruction's hex encoding column (for patching/signatures). Default false to save tokens"`
	Mode      int           `json:"mode,omitempty" jsonschema:"CPU mode: 32 or 64. Default: 64"`
	BaseAddr  string        `json:"base_addr,omitempty" jsonschema:"Base address for display (hex string, e.g. '0x140001000'). Default: 0x0. This maps to file offset 0, so displayed address = base_addr + offset + instruction_position. For PE files, prefer 'va' parameter instead -- it auto-calculates the correct base_addr. ret_search: the module's load base; va list and printed addresses use it"`
	Arch      string        `json:"arch,omitempty" jsonschema:"CPU architecture: x86 (default) or arm. For disassemble"`

	// strings parameters
	MinLength  int    `json:"min_length,omitempty" jsonschema:"Minimum string length for strings operation. Default: 4"`
	MaxResults int    `json:"max_results,omitempty" jsonschema:"Maximum results. annotation_list: Default 50, Max 200. strings: Default 500, Max 2000. pe_info imports: Default 500, Max 100000"`
	Encoding   string `json:"encoding,omitempty" jsonschema:"strings or project index/batch: ascii (default) or comma-separated charsets. See analyze/strings."`

	Project       *ProjectOptions `json:"project,omitempty" jsonschema:"Project actions or storage=local with optional root. See analyze/project."`
	Store         *StoreOptions   `json:"store,omitempty" jsonschema:"result_store: list, name, save, load, delete or export."`
	PEOptions     []string        `json:"pe_options,omitempty" jsonschema:"pe_info or bin_diff: structured PE tables. See analyze/pe_tables."`
	SearchOptions *SearchOptions  `json:"search_options,omitempty" jsonschema:"JSON search window for pattern_search or strings."`
	ResultOptions *ResultOptions  `json:"result_options,omitempty" jsonschema:"Query JSON rows. See analyze/result_options."`
	Reads         []PERead        `json:"reads,omitempty" jsonschema:"pe_read: 1-64 typed reads. See analyze/pe_read."`

	// hexdump parameters
	Length int `json:"length,omitempty" jsonschema:"Number of bytes for hexdump. Default: 256, Max: 4096"`

	// pe_info / elf_info / macho_info parameters
	Section        string `json:"section,omitempty" jsonschema:"Filter by section name (e.g. '.text', '.rdata'). Empty = show all"`
	RVA            string `json:"rva,omitempty" jsonschema:"Hex image-relative address instead of va (xref: target_va). Comma lists for decompile and ret_search. pe_info maps a PE RVA to offset; annotation_set/list use PE RVAs."`
	ResultOffset   int    `json:"result_offset,omitempty" jsonschema:"Paging offset: row index for annotation_list and instruction_search; import index for pe_info; character offset for strings, disassemble, decompile and type_info. Default: 0"`
	MaxOutputChars int    `json:"max_output_chars,omitempty" jsonschema:"Maximum returned text characters for paged analysis output. Default: 32768, Max: 131072. Annotation writes require at least 256; large write results return a short success receipt."`

	// pattern_search parameters
	Pattern string `json:"pattern,omitempty" jsonschema:"pattern_search: hex with ?? wildcards or byte regex with search_options.regex. strings: regex on printable runs."`

	// instruction_search parameters
	Mnemonic        string `json:"mnemonic,omitempty" jsonschema:"Assembly mnemonic for instruction_search, or p-code opcode for decompile_mode=pcode/dataflow."`
	Register        string `json:"register,omitempty" jsonschema:"Optional explicit register operand filter such as R9D, EAX, or RCX. With displacement it also matches the base/index of that [reg+disp] operand, so register=RSP displacement=0xf8 finds [rsp+0xf8] (stack bases are otherwise skipped). For instruction_search. dataflow_search: inputs to keep, comma-separated, as arg3 or a register (its entry value); omit for every input. ret_search: sequences that change this register"`
	Immediate       string `json:"immediate,omitempty" jsonschema:"Optional immediate value filter in hex or decimal, e.g. 0x327 or 807. For instruction_search"`
	Displacement    string `json:"displacement,omitempty" jsonschema:"Memory displacement (hex or decimal) for [reg+offset]. instruction_search accepts up to 16 comma-separated alternatives, e.g. 0x10,0x20. dataflow_search takes one."`
	TraceScope      string `json:"trace_scope,omitempty" jsonschema:"Value tracing scope: seeded (default; functions holding the value as an immediate or read-only constant) or all (every function, also values computed from other constants; slower). For instruction_search"`
	TraceValues     *bool  `json:"trace_values,omitempty" jsonschema:"Trace the immediate through bounded function-local register and stack data flow and report matching call arguments. Default: true when immediate is set. For instruction_search"`
	CallTarget      string `json:"call_target,omitempty" jsonschema:"Optional case-insensitive call target symbol/address substring, e.g. DeviceApi or 0x140002000. Requires immediate value tracing. Defaults findings to call. For instruction_search and dataflow_search"`
	Findings        string `json:"findings,omitempty" jsonschema:"instruction_search: all (default), call (CALL/tail-call value arguments only), or producer (direct instructions and value producers only). dataflow_search: comma list of write, read, call, pass, return, compare, recursion (default all). ret_search: comma list of ret, jmp, call, sys terminators"`
	ReachedOnly     bool   `json:"reached_only,omitempty" jsonschema:"ret_search: only sequences starting at an instruction the code reaches (drops starts inside instructions, padding and data). Default false"`
	GroupByFunction bool   `json:"group_by_function,omitempty" jsonschema:"instruction_search, dataflow_search: list one row per function with its address and counts."`

	FunctionSummary *FunctionSummary `json:"function_summary,omitempty" jsonschema:"instruction_search: select functions by reached instructions and show other mnemonics from each. Implies grouping, no value tracing."`

	// xref parameters
	TargetVA    string `json:"target_va,omitempty" jsonschema:"Target address to find references to (hex or a symbol name), or inclusive range start when target_end_va is set. For xref operation."`
	TargetEndVA string `json:"target_end_va,omitempty" jsonschema:"Inclusive xref end VA (hex) or rva:0x2000. Omit for an exact address."`
	TargetText  string `json:"target_text,omitempty" jsonschema:"xref: find the stored strings containing this text (UTF-8 and UTF-16LE), then the references to each. Instead of target_va"`
	Field       string `json:"field,omitempty" jsonschema:"xref: structure field as Class::member (offset from the PDB or DWARF; the class as decompile prints it or qualified); lists the functions that access it, confirmed by decompiling candidates. Instead of target_va"`

	// type_info parameters
	TypeName string `json:"type_name,omitempty" jsonschema:"type_info: struct/class/union/enum name as decompile prints it (Node) or qualified (geo::Rect), up to 16 comma-separated; prints members with offsets and enum values from the PDB or DWARF. struct_layout: one type to lay over va (default: the global at va)"`

	// Durable user annotations. Unexported rendering data is not part of MCP.
	AnnotationsPath  string                `json:"annotations_path,omitempty" jsonschema:"SQLite annotation database to save/load. Default: user config dir/agent-tool/analysis-annotations.sqlite. Reads do not create a DB; annotation_set creates it."`
	AnnotationID     string                `json:"annotation_id,omitempty" jsonschema:"Exact string ID from annotation_list/set. set partially updates that record; delete requires it. Both require expected_revision. Records are scoped to the binary SHA-256."`
	Batch            []AnnotationBatchItem `json:"batch,omitempty" jsonschema:"annotation_batch: 1..32 set/delete items for this binary/database. Per-item receipts and conflicts; not an all-or-nothing transaction. Output budget must be at least 768*item_count+256."`
	Evidence         []AnnotationEvidence  `json:"evidence,omitempty" jsonschema:"User-supplied supporting observations (max 16); source references are not fetched or automatically verified."`
	Provenance       string                `json:"provenance,omitempty" jsonschema:"Origin/attribution of the user judgment, max 512 bytes."`
	AnchorText       string                `json:"anchor_text,omitempty" jsonschema:"Optional exact raw C line (max 2048 bytes) for decompile reattachment suggestions; does not bypass code_hash validation. Save it when adding a C-line note."`
	ExpectedRevision string                `json:"expected_revision,omitempty" jsonschema:"Exact revision string from annotation_list/set. Required for updates by annotation_id and deletes; stale revisions are rejected."`
	AnnotationPatch  *AnnotationPatch      `json:"annotation_patch,omitempty" jsonschema:"annotation_set by ID: optional sparse fields; omitted fields are preserved. Explicit empty strings clear text. Patch fields override nonempty top-level fields."`
	AnnotationKind   string                `json:"annotation_kind,omitempty" jsonschema:"instruction (default), function, or decompile. decompile anchors a C-body line to its exact code_hash; function uses the entry VA."`
	Label            string                `json:"label,omitempty" jsonschema:"User label, at most 256 UTF-8 bytes. Annotation metadata only; does not rename engine symbols."`
	Comment          string                `json:"comment,omitempty" jsonschema:"User comment, at most 8192 UTF-8 bytes. New records require label or comment."`
	Subject          string                `json:"subject,omitempty" jsonschema:"Optional register/operand/variable meaning target, e.g. rax or local_10. Scoped to this address/line; metadata only."`
	AnnotationStatus string                `json:"annotation_status,omitempty" jsonschema:"hypothesis (default on set), confirmed, or rejected. User assessment, not engine validation. Also a list filter."`
	Line             int                   `json:"line,omitempty" jsonschema:"1-based C-body L number from decompile line_numbers=true. Required with code_hash for annotation_kind=decompile."`
	CodeHash         string                `json:"code_hash,omitempty" jsonschema:"SHA-256 C snapshot from decompile line_numbers=true. Changed snapshots show needs_review instead of attaching to another line."`
	Query            string                `json:"query,omitempty" jsonschema:"decompile dataflow: def #ID, uses #ID, value #ID, origin #ID or links. annotation_list: literal case-insensitive substring in label/comment/subject/provenance/evidence (SQLite case folding is ASCII), max 512 bytes. ret_search: case-insensitive substring of a sequence's instructions or effect, e.g. 'pop rcx' or 'rcx=stack'"`
	LineNumbers      bool                  `json:"line_numbers,omitempty" jsonschema:"decompile: show C-body L numbers and code_hash for setting line annotations. Numbers exclude headers, notes and type definitions."`
	annotations      map[string][]analysisAnnotation
	annotationNotice string

	// bin_diff parameters
	FilePathB string `json:"file_path_b,omitempty" jsonschema:"Second file for bin_diff"`

	// call_graph parameters are reused from VA + Count fields above

	// decompile parameters (also uses VA)
	DecompileProfile bool   `json:"decompile_profile,omitempty" jsonschema:"decompile: include stage_us timings and session reuse for each function."`
	DecompileMode    string `json:"decompile_mode,omitempty" jsonschema:"decompile: c (default), summary, cfg, pcode or dataflow. Use query for SSA values or calls in dataflow. See analyze/decompile."`
	TimeoutSec       int    `json:"timeout_sec,omitempty" jsonschema:"Seconds before the decompile worker is killed. Default: 60, Max: 600. For decompile"`
	PDBPath          string `json:"pdb_path,omitempty" jsonschema:"PDB for a PE image when it is not beside the binary (must match the image GUID); none disables PDB use. Used by decompile, function_at, follow_ptr, struct_layout, xref; other operations find the PDB automatically"`
	PDBForce         bool   `json:"pdb_force,omitempty" jsonschema:"Load pdb_path even when its GUID does not match the image (relinked or patched build with the same code); output carries a warning. Requires pdb_path"`
	IL2CPPSignatures string `json:"il2cpp_signatures,omitempty" jsonschema:"decompile: IL2CPP methodsigs.tsv, Il2CppDumper script.json, or global-metadata.dat. Windows x64 without debug info. Default: adjacent sidecars, then standard Unity metadata locations. Native metadata v39 extraction needs no external runtime; other versions require sidecars. none disables. Unknown/conflicting types stay unlocked. Verified class layouts supply virtual-slot types where receiver types propagate. Names are unchanged"`
	IL2CPPScript     string `json:"il2cpp_script,omitempty" jsonschema:"Alias for il2cpp_signatures"`
	// AssumeBranches is the caller's knowledge of opaque predicates.
	AssumeBranches string `json:"assume_branches,omitempty" jsonschema:"decompile: fix conditional jumps to one side before decompiling, e.g. 0x401a2c=fallthrough,0x401b10=taken (like patching jz to nop/jmp). Only for branches you confirmed (disassembly, runtime trace): the other side is not decompiled. A flow error lists candidates"`
	NoReturnVerify bool   `json:"noreturn_verify,omitempty" jsonschema:"decompile: keep a callee returning when its own code reaches a ret, even if 3+ call sites look non-returning (Ghidra's vote). Use when the output ends right after a call that should return; the result notes such callees"`
}

// Note: follow_ptr uses VA + Count, rtti_dump uses VA, struct_layout uses VA + Length

// AnalyzeOutput holds the tool result.
type AnalyzeOutput struct {
	Result string `json:"result"`
}

var validOperations = map[string]bool{
	"disassemble":        true,
	"instruction_search": true,
	"dataflow_search":    true,
	"ret_search":         true,
	"project":            true,
	"result_store":       true,
	"identify":           true,
	"pe_info":            true,
	"pe_read":            true,
	"elf_info":           true,
	"macho_info":         true,
	"strings":            true,
	"hexdump":            true,
	"pattern_search":     true,
	"entropy":            true,
	"bin_diff":           true,
	"resource_info":      true,
	"imphash":            true,
	"rich_header":        true,
	"overlay_detect":     true,
	"dwarf_info":         true,
	"xref":               true,
	"function_at":        true,
	"call_graph":         true,
	"follow_ptr":         true,
	"rtti_dump":          true,
	"struct_layout":      true,
	"vtable_scan":        true,
	"decompile":          true,
	"type_info":          true,
	"annotation_set":     true,
	"annotation_list":    true,
	"annotation_delete":  true,
	"annotation_batch":   true,
	"annotation_suggest": true,
}

// Handle dispatches to the appropriate operation.
func Handle(ctx context.Context, req *mcp.CallToolRequest, input AnalyzeInput) (*mcp.CallToolResult, AnalyzeOutput, error) {
	result, out, err := handleAnalysis(ctx, req, input)
	if result != nil && result.IsError && (strings.EqualFold(strings.TrimSpace(input.OutputFormat), "json") || input.ResultID != "") && !json.Valid([]byte(out.Result)) {
		data, _ := json.Marshal(resultRow{"operation": input.Operation, "error": out.Result})
		return errorResult(string(data))
	}
	return result, out, err
}

func handleAnalysis(ctx context.Context, req *mcp.CallToolRequest, input AnalyzeInput) (*mcp.CallToolResult, AnalyzeOutput, error) {
	op := strings.ToLower(strings.TrimSpace(input.Operation))
	allOps := "disassemble, instruction_search, dataflow_search, ret_search, project, result_store, identify, pe_info, pe_read, elf_info, macho_info, strings, hexdump, pattern_search, entropy, bin_diff, resource_info, imphash, rich_header, overlay_detect, dwarf_info, xref, function_at, call_graph, follow_ptr, rtti_dump, struct_layout, vtable_scan, decompile, type_info, annotation_set, annotation_list, annotation_delete, annotation_batch, annotation_suggest"
	if op == "" {
		return errorResult("operation is required (" + allOps + ")")
	}
	if !validOperations[op] {
		return errorResult(fmt.Sprintf("unknown operation: %s (available: %s)", op, allOps))
	}
	if err := input.bindStorage(ctx, req, op); err != nil {
		return errorResult(err.Error())
	}
	if (input.Store != nil) != (op == "result_store") {
		return errorResult("store requires operation=result_store and an action")
	}
	if input.FunctionSummary != nil && op != "instruction_search" {
		return errorResult("function_summary requires operation=instruction_search")
	}
	if input.DecompileProfile && op != "decompile" {
		return errorResult("decompile_profile requires operation=decompile")
	}
	if input.DecompileMode != "" && op != "decompile" {
		return errorResult("decompile_mode requires operation=decompile")
	}
	if input.Reads != nil && op != "pe_read" && op != "result_store" {
		return errorResult("reads requires pe_read")
	}
	if input.Ranges != nil && op != "disassemble" {
		return errorResult("ranges requires operation=disassemble")
	}
	if input.ResultOffset < 0 {
		return errorResult("result_offset must be non-negative")
	}
	if input.PDBForce && (input.PDBPath == "" || input.PDBPath == "none") {
		return errorResult("pdb_force needs pdb_path: name the PDB file to load despite a GUID mismatch (a PDB found automatically is never forced)")
	}
	if input.MaxOutputChars <= 0 {
		input.MaxOutputChars = defaultAnalyzeOutputChars
	}
	if input.MaxOutputChars > hardAnalyzeOutputChars {
		return errorResult(fmt.Sprintf("max_output_chars must be at most %d", hardAnalyzeOutputChars))
	}
	if op == "pe_info" {
		if input.MaxResults <= 0 {
			input.MaxResults = defaultPEImportResults
		}
		if input.MaxResults > hardPEImportResults {
			return errorResult(fmt.Sprintf("max_results for pe_info must be at most %d", hardPEImportResults))
		}
	}

	if op == "project" {
		return handleProject(ctx, req, input)
	}
	if input.FilePath == "" {
		input.FilePath = input.Path
	}
	if input.FilePath == "" {
		return errorResult("file_path is required")
	}
	resolvedPath, err := input.scope.resolve(ctx, req, input.FilePath)
	if err != nil {
		return errorResult(fmt.Sprintf("cannot resolve file_path: %v", err))
	}
	input.FilePath = resolvedPath
	if input.scope != globalStorage && input.PDBPath != "" && input.PDBPath != "none" {
		input.PDBPath, err = input.scope.resolve(ctx, req, input.PDBPath)
		if err != nil {
			return errorResult(fmt.Sprintf("cannot resolve pdb_path: %v", err))
		}
	}
	if input.IL2CPPSignatures != "" {
		if input.IL2CPPScript != "" && input.IL2CPPScript != input.IL2CPPSignatures {
			return errorResult("use either il2cpp_signatures or il2cpp_script, not conflicting values")
		}
		input.IL2CPPScript = input.IL2CPPSignatures
	}
	if input.IL2CPPScript != "" && input.IL2CPPScript != "none" {
		input.IL2CPPScript, err = input.scope.resolve(ctx, req, input.IL2CPPScript)
		if err != nil {
			return errorResult(fmt.Sprintf("cannot resolve il2cpp_script: %v", err))
		}
	}
	input.IL2CPPSignatures = input.IL2CPPScript
	if input.AnnotationsPath != "" {
		input.AnnotationsPath, err = input.scope.resolve(ctx, req, input.AnnotationsPath)
		if err != nil {
			return errorResult(fmt.Sprintf("cannot resolve annotations_path: %v", err))
		}
	}
	if input.FilePathB != "" {
		input.FilePathB, err = input.scope.resolve(ctx, req, input.FilePathB)
		if err != nil {
			return errorResult(fmt.Sprintf("cannot resolve file_path_b: %v", err))
		}
	}

	// Symlink check
	if !common.GetAllowSymlinks() {
		if lfi, err := os.Lstat(input.FilePath); err == nil && lfi.Mode()&os.ModeSymlink != 0 {
			return errorResult("symlinks are not allowed (see set_config allow_symlinks)")
		}
	}

	fi, err := os.Stat(input.FilePath)
	canManageMissing := input.Store != nil && input.ResultID == "" && (input.Store.Action == "list" || input.Store.Action == "delete" || input.Store.Kind == "layout")
	if err != nil && !(os.IsNotExist(err) && canManageMissing) {
		if os.IsNotExist(err) {
			return errorResult(fmt.Sprintf("file not found: %s", input.FilePath))
		}
		return errorResult(fmt.Sprintf("cannot access file: %v", err))
	}
	if fi != nil && fi.IsDir() {
		return errorResult("path is a directory, not a file")
	}

	// No global file size check for analyze -- most operations (disassemble,
	// call_graph, xref, *_info) use lazy section-based reading and don't load
	// the entire file. Operations that do (strings, entropy, bin_diff) have
	// their own per-operation size checks. This allows analyzing multi-GB
	// binaries with debug symbols (common for game servers).

	if (input.PEOptions != nil || input.SearchOptions != nil || input.ResultOptions != nil) && input.OutputFormat != "" && !strings.EqualFold(strings.TrimSpace(input.OutputFormat), "json") {
		return errorResult("use JSON output for structured options")
	}
	if op == "strings" && extendedStrings(input.Encoding, input.SearchOptions) && input.OutputFormat == "" {
		input.OutputFormat = "json"
	}
	if input.PEOptions != nil {
		if op != "pe_info" && op != "bin_diff" || input.RVA != "" || input.Section != "" {
			return errorResult("pe_options requires JSON pe_info or bin_diff without section/rva")
		}
		if op == "bin_diff" && input.FilePathB == "" && input.ResultID == "" {
			return errorResult("file_path_b required")
		}
		input.OutputFormat = "json"
	}
	if input.SearchOptions != nil {
		if (op != "strings" && op != "pattern_search") || op == "strings" && input.SearchOptions.Regex {
			return errorResult("use search_options with JSON pattern_search or strings (strings uses pattern directly)")
		}
		input.OutputFormat = "json"
	}
	if input.ResultOptions != nil {
		if len(input.ResultOptions.SourceRows) > 0 && (op != "pe_read" || input.FromResult == "" || input.ResultIndex != 0) {
			return errorResult("source_rows requires pe_read with from_result and no result_index")
		}
		if strings.HasPrefix(op, "annotation_") {
			return errorResult("result_options requires analysis JSON")
		}
		input.OutputFormat = "json"
	}
	if op == "identify" {
		input.OutputFormat = "json"
	}
	page := input
	owner := common.ToolSession(ctx)
	if req != nil && req.Session != nil {
		owner = req.Session
	}
	if input.Store != nil {
		if input.Store.Output != "" {
			opts := *input.Store
			input.Store = &opts
			input.Store.Output, err = input.scope.resolve(ctx, req, input.Store.Output)
			if err != nil {
				return errorResult(err.Error())
			}
		}
		data, err := manageResults(owner, input)
		if err != nil {
			return errorResult(err.Error())
		}
		return successResult(data)
	}
	if cached, err := prepareAnalysis(&input, op, owner); err != nil {
		return errorResult(err.Error())
	} else if cached != nil {
		if input.ResultOptions != nil {
			derived := *cached
			derived.native = true
			derived.matched = 0
			if err := derived.finish("", input); err != nil {
				return errorResult(err.Error())
			}
			return derived.respond(page)
		}
		return cached.respond(page)
	}
	if vaOperations[op] {
		if err := resolveSymbolArgs(&input); err != nil {
			return errorResult(err.Error())
		}
	}

	var result string
	switch op {
	case "disassemble":
		result, err = opDisassembleContext(ctx, input)
	case "instruction_search":
		result, err = opInstructionSearch(input)
	case "dataflow_search":
		result, err = opDataflowSearch(input)
	case "ret_search":
		result, err = opRetSearch(input)
	case "pe_read":
		result, err = opPERead(input)
	case "identify":
		err = identifyImage(input)
	case "pe_info":
		if input.PEOptions != nil {
			err = structuredPE(input)
		} else {
			result, err = opPEInfo(input)
		}
	case "elf_info":
		result, err = opELFInfo(input)
	case "macho_info":
		result, err = opMachOInfo(input)
	case "strings":
		result, err = opStrings(input)
	case "hexdump":
		result, err = opHexdump(input)
	case "pattern_search":
		result, err = opPatternSearch(input)
	case "entropy":
		result, err = opEntropy(input)
	case "bin_diff":
		if input.PEOptions != nil {
			err = structuredPE(input)
		} else {
			result, err = opBinDiff(input)
		}
	case "resource_info":
		result, err = opResourceInfo(input)
	case "imphash":
		result, err = opImphash(input)
	case "rich_header":
		result, err = opRichHeader(input)
	case "overlay_detect":
		result, err = opOverlayDetect(input)
	case "dwarf_info":
		result, err = opDWARFInfo(input)
	case "xref":
		result, err = opXref(ctx, input)
	case "function_at":
		result, err = opFunctionAt(input)
	case "call_graph":
		result, err = opCallGraph(input)
	case "follow_ptr":
		result, err = opFollowPtr(input)
	case "rtti_dump":
		result, err = opRTTIDump(input)
	case "struct_layout":
		result, err = opStructLayout(input)
	case "vtable_scan":
		result, err = opVtableScan(input)
	case "decompile":
		result, err = opDecompile(ctx, input)
	case "type_info":
		result, err = opTypeInfo(input)
	case "annotation_batch":
		result, err = opAnnotationBatch(ctx, input)
	case "annotation_suggest":
		result, err = opAnnotationSuggest(ctx, input)
	case "annotation_set", "annotation_list", "annotation_delete":
		result, err = opAnnotations(ctx, input)
	}

	if err != nil {
		return errorResult(err.Error())
	}

	if input.view != nil {
		if err := input.view.finish(result, input); err != nil {
			return errorResult(err.Error())
		}
		return input.view.respond(page)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: result}},
	}, AnalyzeOutput{Result: result}, nil
}

// Register adds the analyze tool to the MCP server.
func Register(server *mcp.Server) {
	common.SafeAddYieldingTool(server, &mcp.Tool{
		Name:        "analyze",
		Description: `Inspect PE/ELF/Mach-O files without executing them. For x86/x64 PE/ELF, decompile returns C by default or use decompile_mode for summary, cfg, pcode or dataflow. Use disassemble with ranges for filtered x86 listings, instruction_search for operands and function_summary, pattern_search for bytes and pe_read for typed PE arrays. project manages reusable analysis. identify detects file format. pe_options selects PE tables. result_options filters, joins and groups JSON. result_store saves or exports results. Use va or rva. output_format=json returns rows and a result_id for paging or from_result. See agent_tool_help topic="analyze/<operation>".`,
	}, Handle)
}

func errorResult(msg string) (*mcp.CallToolResult, AnalyzeOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}, AnalyzeOutput{Result: msg}, nil
}

func successResult(msg string) (*mcp.CallToolResult, AnalyzeOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}, AnalyzeOutput{Result: msg}, nil
}
