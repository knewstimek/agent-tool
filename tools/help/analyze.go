package help

// helpAnalyze is an indexed topic: a bare topic="analyze" request returns the
// intro plus the first line of every "## " section, so each section must open
// with a self-contained one-line summary. Keep sections to what changes the
// agent's next call (examples, parameters, how to read the output, what to try
// on failure). Engine internals are neither help nor README text.
func helpAnalyze() string {
	return `# analyze -- static binary analysis

Reads PE, ELF and Mach-O files without executing or modifying them.
  analyze(operation="<name>", file_path="/path/to/binary", ...)

Shared conventions:
- Keep the default for reading. For machine-readable pages and reuse,
  set output_format="json" and see analyze/results.
- Use rva instead of va for hex offsets from the image base. For xref it
  replaces target_va; target_end_va="rva:0x2000" gives an inclusive end.
- va takes a hex address ("0x140001000") or a symbol: export, import, PDB/DWARF
  function or global, name+0x10. Names match exactly, then by scope suffix
  (area or Rect::area for geo::Rect::area), then ignoring case. An overloaded
  name is an error listing each address; an unknown name lists similar ones.
- Addresses are virtual addresses of the image as linked: not file offsets and
  not live ASLR addresses. pe_info converts an RVA to a file offset.
- Long output stops at max_output_chars (default 32768, max 131072) and names
  the result_offset that continues it.
- strings, entropy and bin_diff load the whole file and are limited by
  max_file_size_mb (set_config, default 100); the other operations are not.
  Symlinks are rejected. For live process memory use memtool.

Typical order:
  1. pe_info / elf_info / macho_info -- sections, imports, W+X warnings
  2. entropy, overlay_detect -- packed/encrypted sections, appended payloads
  3. strings, pattern_search, then xref -- find data, then the code that uses it
  4. function_at, then decompile (C) or disassemble; type_info for types the C names
  5. call_graph, instruction_search, dataflow_search -- callers/callees, constants
     reaching call arguments, where arguments and fields go
  6. vtable_scan, rtti_dump, struct_layout, follow_ptr -- C++ classes and data
  7. annotation_set -- keep findings across sessions
  Also: imphash, rich_header, resource_info, dwarf_info, bin_diff

## decompile
Read x86/x64 PE and ELF functions as C or query summaries, basic blocks, p-code and dataflow.
  analyze(operation="decompile", file_path="/path/to/game.exe", va="0x140001000")
  analyze(operation="decompile", file_path="/path/to/libfoo.so", va="parse_header, 0x401230")

  decompile_mode defaults to c. Only c accepts line_numbers.
    summary  Static counts and up to 16 direct targets. Loads and stores include
             implicit stack accesses. unresolved_jumps counts indirect jumps
             excluded from call and return counts.
    cfg      Basic block IDs, first and last op addresses and successor IDs.
    pcode    Translated operations with byte widths.
    dataflow Match output to inputs by #ID within the same function. A trailing
             ? marks unresolved storage. Read value_id from JSON, then repeat
             with query="def #12" for its definition, "uses #12" for consumers,
             "value #12" for both or "origin #12" for upstream definitions
             including INPUT. Clear mnemonic and reset offset when switching.
             use_count counts operand slots. expression may retain #IDs.
             nz_mask marks possibly set bits, known_zero marks clear bits.
             unsigned_min/max and step estimate possible values when available.
             Use query="links" for inferred call arguments and returns. Missing
             fields are unknown. no_return marks calls expected not to return.
             IDs from links are local to that view.
  For pcode and dataflow, mnemonic selects one p-code opcode before paging.
  Detail views take count (default 512, max 4096) and offset (zero-based
  matching row per function). Continue with offset=next_start. JSON queries
  apply to the collected window. Page saved rows with result_id/result_offset.
  Example: analyze(operation="decompile", file_path=..., va="parse_header",
    decompile_mode="dataflow", mnemonic="LOAD", output_format="json",
    result_options={"select":["va","output","inputs"]})
  Pass a summary's result_id as from_result to inspect its functions.
  confidence marks inferred links, estimates or limited evidence. Check
  review_reasons on the first row per function and unresolved operands.
  Missing flags do not prove correctness. decompile_profile=true shows stage_us
  (elapsed microseconds across attempts) and session_hit for reused dataflow.

  Architecture, layout and calling convention come from the file (MSVC, gcc, Go ABI).
  Names, prototypes, struct/enum types, globals and locals come from debug info;
  the first source that applies wins:
    PDB (PE): found via the image's RSDS record, then beside the image, and used
      only when its GUID matches. pdb_path points elsewhere; pdb_path="none"
      disables it; pdb_force=true loads a mismatching PDB (relinked or patched
      image with the same code) and the output carries a warning.
    DWARF: embedded in ELF and MinGW/Go PE images.
    IL2CPP (Windows x64): il2cpp_signatures takes methodsigs.tsv, Il2CppDumper
      script.json or global-metadata.dat (v39 is read natively, other versions
      need an exported sidecar). Sidecars beside the binary and the standard
      Unity metadata locations are found automatically; pass the path when
      several metadata files exist or the image is stripped; "none" disables.
      It adds signatures and proven virtual-slot types, never names. A
      binary_sha256 header in the TSV must match the image. A sibling
      il2cpp-types.json supplies class layouts (docs/il2cpp-types.md).

  After each function come the definitions of the structs, unions and enums its
  C names (member offsets, bitfields, base classes, enum values), up to 6000
  characters and 32 members per type. For a type that was cut, or one reached
  only through a member (Point in n->pos[0].x):
    analyze(operation="type_info", file_path=..., type_name="Point, geo::Rect")

  Large functions retry automatically up to 100,000 instructions. For a slow
  function, request it alone with timeout_sec=240. The 2 GB heap limit and
  timeout apply across retries. Calls reuse a loaded worker for 10 minutes.
  Server environment: AGENT_TOOL_ANALYZE_THREADS sets the scan threads
  (default NumCPU/4, between 2 and 4); AGENT_TOOL_NO_ANALYSIS_CACHE=1 disables
  the on-disk cache of whole-binary scans.
  Every function of a binary is a CLI job, not a tool call (minutes on a large
  program). Run it in the background and read the file:
    agent-tool decompile-all [-profile] [-j workers] [-timeout sec] [-pdb path [-pdb-force]]
        [-il2cpp-signatures path|none] [-limit n] [-o out.jsonl] <binary>
  JSONL entries contain C or an error. Rerun to retry errors (raise -timeout
  above 30 for timeouts). Failures show error_kind and, when available,
  failed_stage and partial (counts and sample P-code). If partial.incomplete
  is true, translation stopped before the block graph was available.

  Reading the output:
    Imported functions print by name, delay-loaded ones included. An import by
      ordinal is named from the DLL beside the binary or in the Windows system
      directory; Ordinal_<n> means that DLL is not on this host.
    A va inside a function is moved to its start when x64 .pdata gives exact
      extents; otherwise a note asks you to confirm the start with function_at.
    halt_baddata(): that path ran into bytes that are no instruction; the rest
      of the function is still valid.
    "Function flow out of bounds: X flows to Y" + halt_missing(): obfuscated
      flow (junk bytes behind opaque predicates) was cut at the function's
      x64 .pdata extent; the rest prints.
    "Flow exceeded maximum allowable instructions": the same cause without a
      .pdata extent to cut at (x86, leaf functions); nothing prints.
    For both, fix the branch directions a runtime trace or disassembly
    established and retry:
      analyze(operation="decompile", file_path=..., va="0x140012340",
              assume_branches="0x140012375=taken,0x1400123a2=fallthrough")
    Each listed conditional jump is treated as jmp / nop: the other side is not
    decompiled, the C marks each one, and addresses no decompiled flow reached
    are listed.
    Output ending right after a call that should return, with a warning naming
      the callee: it was judged non-returning from its call sites.
      noreturn_verify=true keeps callees whose code reaches a ret returning.

  Parameters:
    va: function entry, hex or symbol (PDB names are qualified:
        Player::TakeDamage); up to 16, comma-separated
    pdb_path, pdb_force, il2cpp_signatures (alias il2cpp_script): see above
    timeout_sec: worker time limit (default 60, max 600)
    assume_branches: <hex address>=taken|fallthrough, comma-separated (max 256)
    noreturn_verify: keep voted non-returning callees whose code reaches a ret returning
    line_numbers: print C-body L numbers and code_hash (for annotation_set)
    annotations_path: notes database to render (see annotation_set)
    max_output_chars / result_offset: output cap and continuation

## type_info
Print struct/class/union/enum definitions by name from the PDB or DWARF.
  analyze(operation="type_info", file_path="/path/to/game.exe", type_name="Player, EState")

  Structs, classes and unions list every member with its offset (+0x10 int w_;),
  bitfield bit ranges, base classes (super_Base) and union alternatives; enums
  list each value in hex and decimal. Names match qualified (geo::Rect), as
  decompile prints them (Rect), or ignoring case. A short name shared by several
  namespaces prints each; an unknown one lists similar names. Tagless C structs
  (typedef struct {...} Obj) are found by the typedef name.

  Parameters:
    type_name: up to 16 names, comma-separated (required)
    pdb_path / pdb_force: as for decompile
    max_output_chars / result_offset: output cap and continuation

## results
Choose JSON rows, page a saved result or use its addresses in another analysis.
  analyze(operation="instruction_search", file_path="sample.exe", mnemonic="MOV",
          displacement="0x10", function_summary={}, output_format="json")
  analyze(operation="instruction_search", file_path="sample.exe",
          result_id="<id>", result_offset=20)
  analyze(operation="instruction_search", file_path="sample.exe",
          from_result="<id>", function_summary={"show":"CALL"})
  analyze(operation="disassemble", file_path="sample.exe",
          from_result="<id>", result_index=2, output_format="json")

  Omit output_format for the usual response. json returns one JSON document.
  Annotation operations keep their own JSON and IDs. Other operations return
  rows, total, offset and a temporary result_id. Report rows may contain
  section, field/value or text. Join long values in part order while more
  is true. strings queries reassemble fragments before filtering, grouping
  or joining. Selecting a fragment selects the whole run once. Joins use
  the first fragment index. partial means input or collection was limited.

  To page, repeat operation and file_path with result_id and result_offset
  set to next_offset. No next_offset means the last page. max_results and
  max_output_chars limit the page; some operations also limit collection.
  Raise max_output_chars if one row cannot fit. A result_id replays saved
  rows. Add result_options to query them. Omit the ID to rerun. Results
  expire on idle or eviction. Rerun the original query if unavailable.

  from_result starts a new analysis in the same session on the same file.
  result_index counts from zero in the full saved result, across pages.
  instruction_search and dataflow_search use the remaining known functions.
  decompile takes up to 16 distinct entries. pe_read takes one row per read.
  Other address operations take
  one addressed row. For raw offsets use disassemble or hexdump.

  address_format in JSON selects both (default), va or rva for mapped
  address fields. Addresses are hex strings. Raw offset is a byte count.
  Operand text and report text keep their original notation. The same
  address conventions apply to all calls that accept va, including rva
  lists for decompile and ret_search.

  For filtering, sorting, sets or summaries see result_options.
  For saved names, persistent copies and exports see result_store.

## project
Register binary versions, reuse an index and resume a named local project.
  analyze(operation="project", project={"name":"demo","action":"create"})
  analyze(operation="project", file_path="app.exe",
          project={"name":"demo","action":"register"})
  analyze(operation="project", project={"name":"demo","action":"index",
          "member":1,"profile":true})
  analyze(operation="project", project={"name":"demo","action":"lookup",
          "member":1,"kind":"string","query":"version"})

  Storage is global by default. To keep data in a portable folder:
    analyze(operation="project", project={"name":"demo","action":"create",
            "storage":"local","root":"case"})
    analyze(operation="project", file_path="app.exe", project={"name":"demo",
            "action":"register","storage":"local","root":"case"})
    analyze(operation="annotation_list", file_path="app.exe",
            project={"storage":"local","root":"case"})

  Repeat storage and root on each call, including result IDs and layout reads.
  Outside operation=project supply only these two project fields. root defaults
  to the workspace. Relative files resolve inside root. Keep sources and
  custom annotation paths there. Projects in one root share annotations,
  saved results and layouts. Separate roots isolate them. No automatic import.
  Move the folder with its hidden .agent-tool directory between sessions.
  The shared analysis cache stays global. See result_store for named copies.

  Keep name and action inside project. list needs no name. open or summary
  returns counts, recent records, last progress and next tasks. files lists
  versions. Use the returned member, never assume an ID. Only register
  needs file_path. Supply annotations_path for an existing custom database.
  Registration snapshots notes and saved result descriptors. Repeat it to
  refresh links. Same-path changes create a new member. To relate a different
  path set parent to an older member. links accepts member and optional kind
  annotation or result. Source annotations and saved results stay independent.

  index: project.min_length counts characters (default 4). Supply top-level
  encoding="utf8,cp949" to index multiple encodings separately (default ascii).
  lookup searches previews up to 4096 UTF-8 bytes. compare uses full text.
  Compare string snapshots with the same tool, min_length and encoding list.
  Re-index legacy truncated snapshots before comparing them.
  symbols accepts a PDB path or none. Default checks the adjacent same-stem PDB.
  Re-run index after settings or symbols change. Set rebuild=true to recompute.
  clear_index removes derived data for this member. lookup searches the indexed
  snapshot with optional query and kind: format, function, symbol, string,
  type, reference, import or library. Direct call references and instruction
  counts are x86/x64 estimates. Library hints come from declared module names
  or symbol prefixes. Check review and evidence before treating them as known.

  compare: index both versions first. Pass member for the newer version
  and optionally parent. Default kind function. Also accepts symbol, type,
  string, reference or import. Filter query by unchanged, moved, changed,
  added, removed, review or affected. Check reason, confidence and review_links.
  Affected means a direct or indirect caller of a changed function. Proposals
  never transfer names, types or notes automatically.

  Add profile=true for microsecond timings, cache status and index counts
  where available. Page with top-level max_results (default 50, max 500)
  and result_offset=next_offset. See project_records for notes, tasks and
  saved queries. See project_batch for parallel lookups.

## project_records
Keep evidence, types, session progress and repeatable queries in a project.
  analyze(operation="project", project={"name":"demo","action":"put",
          "member":1,"key":"ui","kind":"finding","record":{"text":"UI title",
          "state":"hypothesis","source":"review","evidence":["string table"]}})
  analyze(operation="project", project={"name":"demo","action":"search","query":"UI"})

  put creates a project-wide key. For an update pass the current revision
  and full replacement record. Keep kind and member fixed. On conflict read
  records first. history lists revisions. search spans files, index rows,
  annotations, saved result links and current records. Narrow by kind or
  member. Use records with key to reopen one current record.
  For named results, records and history compare result_snapshot against
  the last registration. Refresh with register. Check result_status for
  linked, replaced, missing or unverified (older records).
  Optional record fields: title, related (record keys), annotation (linked
  annotation ID), result (linked saved name), target (address, name or key).
    finding: text, source, state fact or hypothesis, evidence strings or
      annotation. Optional confidence 0-1.
    struct: target and layout, e.g. {"types":"u16,u32"} or {"saved_layout":"pair"}.
    enum: target and enum, e.g. {"0":"ready","1":"busy"}.
    query: request with operation and options, omitting files and session IDs.
      For pe_read with type_key, give reads with addresses only. The type
      revision is pinned. action replay takes key and optional revision.
    task: session label, text and state open or done. tasks lists open tasks.
    progress: session label, text, target and next. timeline filters on an
      exact session label in query. Open the project to resume.

## project_batch
Run up to 16 lookups on a shared member index and pass rows by job ID.
  analyze(operation="project", project={"name":"demo","action":"batch",
          "member":1,"jobs":[{"id":"names","kind":"symbol","summary":true},
          {"id":"match","kind":"function","from":"names",
           "from_key":"va","match":"va","max_results":10}]})

  Inherits index settings unless overridden and checks the source. Each job
  accepts kind and query as in lookup. from alone filters a prior job.
  With from_key and match, match the prior field to a field in this job.
  Jobs consume full matches even when summary hides rows. Limit output with
  max_chars or max_results. timeout_ms applies to one running job. Inspect
  status, error, partial and total per job. IDs are local to this batch.

## result_store
Manage session results, opt into reusable local copies or export all rows.
  analyze(operation="result_store", file_path="app.exe", store={"action":"list"})
  analyze(operation="result_store", file_path="app.exe", result_id="<id>",
          store={"action":"save","name":"titles"})
  analyze(operation="result_store", file_path="app.exe",
          store={"action":"load","name":"titles"})
  analyze(operation="result_store", file_path="app.exe", result_id="<id>",
          store={"action":"export","output":"titles.csv"})

  name labels a session result_id. save persists that ID under a new name.
  load returns a fresh ID and page. Use the original operation to page it.
  Supply file_path_b for comparisons. Changed sources cannot be restored.
  list shows session results, disk copies for this file and shared layouts.
  Use max_results and result_offset for long lists. delete takes either
  result_id for the session or name for disk. Disk copies survive restarts.
  Use the same project.storage and root for local copies. No overwrites.

  Save a layout with store={"action":"save","kind":"layout","name":"pair"}
  and reads=[{"types":"u16,u16","stride":8}]. Use kind=layout to load
  or delete by name. For pe_read use reads=[{"rva":"0","saved_layout":"pair"}].
  Export to a new .csv or .jsonl. Rows include index and partial. JSONL
  wraps each row under row. CSV columns row.* hold JSON values, including
  quoted strings and nested data. A blank cell means a missing field.

## result_options
Filter, group and sort JSON rows or query saved rows without rerunning.
  analyze(operation="strings", file_path="sample.exe",
          result_options={"group_by":["value"],"aggregate":["count"],
                          "sort":["-count"],"top":10})
  analyze(operation="pe_read", file_path="sample.exe", result_id="<id>",
          result_options={"filter":[{"field":"values.price","op":"ge","value":"10"}],
                          "select":["rva","values.price"]})

  result_options returns JSON. Use the original operation, file and result_id
  to create a new ID from all saved pages. Page the new ID without options.
  summary=true saves the rows and returns metadata only. Check partial for
  incomplete input. matched counts filtered rows before distinct, grouping
  and top. total counts final rows. Use next_offset for the next page.

  Order of operations:
    rows: zero-based source indices and inclusive ranges like ["4","0-2"].
    set: union, intersection or difference with other="<result_id>" from
      the same session, files and address format. keys selects comparison
      fields (default whole row). First occurrence wins in left then right order.
    join: instead of set, try {"join":"left","other":"<id>","keys":["index"]}.
      Use right_keys for different field names. inner keeps matches, left
      also keeps unmatched inputs with null right. Keys match exact JSON
      values. Null and missing keys never match. Duplicate matches expand
      in left then right order. Use left.field, right.field, left_index and
      right_index. Check partial for capped inputs or output (10000 rows,
      8 MiB before filtering). Session, files and address format must match.
    derive: add columns before filtering. See calculations.
    filter: all conditions must match (any=true for OR). Use string values
      with eq ne lt le gt ge contains. Missing fields fail except for missing.
      exists and missing omit value. Use dots for objects and array indices
      like values.0. Numeric strings compare as numbers.
    distinct: keep first per field list.
    group_by: field list. aggregate: ["count","sum:size","min:size","max:size"].
      Without grouping, aggregate across all rows. Count includes every row.
      Other aggregates skip missing/null. Sums return decimal strings.
    sort: stable field list, - prefix descending. top limits rows. select
      returns only named fields with literal path keys. Keep addresses to reuse.
  Limit 64 field options combined. See pe_read for source_rows.

## calculations
Add calculated columns and summarize them with result_options.
  analyze(operation="strings", file_path="sample.exe",
          result_options={"derive":[{"name":"ratio","op":"div",
            "args":["byte_length","chars"]}],"aggregate":["median:ratio","p95:ratio"]})

  derive runs in order. Args are field paths or =literal. Missing and null
  inputs yield null. Choose add/sub/mul/div, concat, slice (text, start,
  exclusive end in characters), or if with a filter condition in when and
  two args for true/false. convert takes value, source unit, target unit
  (B, KB/MB/GB, KiB/MiB/GiB or ns/us/ms/s/min/h). Division by zero fails.
  time takes value, unit, source zone, display zone. Use unix_s/ms/us/ns
  with =UTC, rfc3339 with =offset or wall (YYYY-MM-DD HH:MM:SS) with
  an explicit zone. Use =Asia/Seoul or =UTC for display. Supply offsets
  for ambiguous local times. Source columns are preserved.

  Additional aggregate forms: avg:x, median:x, stddev:x (population),
  p0:x through p100:x (nearest rank), frequency:x (text keys),
  histogram:x:10 (positive width, lower bound keys), unique:x,
  null_rate:x and missing_rate:x (fractions of all rows). Numeric results
  use decimal strings. Empty numeric summaries and rates return null.

## disassemble
Disassemble x86 or ARM at a VA or file offset. Use ranges for filtered x86 listings with preceding context.
  analyze(operation="disassemble", file_path="/path/to/app.exe", va="0x140001000")
  analyze(operation="disassemble", file_path="/path/to/arm_binary",
          offset=0, count=50, mode=64, arch="arm")

  analyze(operation="disassemble", file_path="sample.exe", ranges=[
          {"rva":"0x1000","length":256,"include":"^call ","before":2},
          {"offset":768,"length":64,"exclude":"^int3$"}])

  ranges (x86 only): 1-16 entries, 1 MiB total. Give a byte length and one
  start per entry: offset (integer), PE va or PE rva (hex, one file-backed
  section). rva prints relative addresses. Set mode for raw offsets. Only
  offset accepts base_addr. Omit top-level va/offset and stop_at_ret.
  Each range starts decoding at its first byte and can span functions.
  include/exclude: case-insensitive regex on Intel text (up to 256 bytes
  each), before: 0-8 preceding lines. Exclude also hides context lines.
  count caps rows per range including context. At the cap, restart at the
  next match with the remaining length. For whole-image operand filters
  and function counts see instruction_search.

  Prefer va: the file offset, base address and mode come from the headers, and
  decoding stops at the function's end when .pdata gives it, so it never runs
  into the next function. With offset you set mode/arch/base_addr yourself.

  Output: address: instruction  [; import/export symbol] [; user note]
  x86 uses Intel syntax. Bytes that do not decode print as "db 0xNN" / ".word"
  and are skipped. A switch table the compiler placed inside the code prints as
  one "; switch table, N x 4-byte entries" line with its case targets. When the
  instruction cap is hit, a truncation note names the va to resume from.

  Parameters:
    va: start address, hex or symbol
    offset: file offset to start from when va is not used (default 0)
    count: instructions to decode (default 50, max 1000)
    stop_at_ret: stop at the function's return (RET + padding or a new prologue)
    show_bytes: add the hex encoding column (default false)
    arch: x86 (default) or arm; mode: x86 16/32/64, arm 32/64 (default 64)
    base_addr: address shown for file offset 0 (hex, default 0); displayed
               address = base_addr + offset + position. Only with offset.
    annotations_path: notes database to render (see annotation_set)
    max_output_chars / result_offset: output cap and continuation

## function_at
Find the function containing an address (PE), with a confidence for its start, and disassemble it.
  analyze(operation="function_at", file_path="/path/to/binary.exe", va="0x140001000")

  The best available source decides the start: a matching PDB (exact, also for
  x86), x64 .pdata, for x64 leaf functions (no unwind data) the code layout,
  the export table plus direct-call targets and vtable/callback pointers
  discovered from it, and last a prologue/epilogue pattern scan for code no
  export reaches.

  READ these before trusting the result:
    start_source: pdb | pdata | layout | export | call-target | prologue | heuristic | heuristic-misaligned
    confidence:   exact (PDB / .pdata / named export) | high (direct-call target, x64 leaf from layout)
                | medium (strong prologue) | low (weak/uncertain)
  "exact" and "high" are trustworthy, "medium" is a good guess, "low" is not
  authoritative. "low" with start_source "heuristic-misaligned" means the start
  points INTO an instruction: do NOT build on it. Call function_at on a nearby
  export instead, or disassemble backward to find the real prologue.

  Parameters:
    va: address inside the function, hex or symbol (required)
    count: instructions to disassemble (default 50, max 200)
    pdb_path / pdb_force: as for decompile

## xref
Find the code and data that reference an address, a range, the strings containing a text, or a struct field (PE/ELF/Mach-O).
  analyze(operation="xref", file_path="/path/to/binary", target_va="0x140001000")
  analyze(operation="xref", file_path="/path/to/binary",
          target_va="0x140020000", target_end_va="0x140020fff")
  analyze(operation="xref", file_path="/path/to/binary", target_text="Login failed")
  analyze(operation="xref", file_path="/path/to/binary", field="Player::health")

  Every reference names the function it sits in ("; in World::Tick+0x42") and
  the summary counts the referencing functions.
  Reference kinds:
    Code: CALL/JMP/Jcc, RIP-relative and absolute operands, immediates (ARM64
      BL/B/ADRP pairs, ARM32 BL/B). A lea/mov of the target followed by call/jmp
      through that register is reported as a CALL ("then call rax").
    DATA: x64 MSVC tables and arrays read through the image base. A switch case
      block reports the dispatch jump that leads to it (JMP, "switch case N").
    PTR: pointers stored in data sections -- vtable slots (with the slot index),
      function-pointer and callback tables.

  target_text finds up to 16 stored strings (UTF-8/ASCII and UTF-16LE)
    containing the text and lists the references to each; max_results is shared.
  field is Class::member (Go: pkg.Type::field), the class as decompile prints it
    or qualified; the offset comes from the PDB/DWARF, inherited members
    included. Functions using that offset are decompiled: those whose C names
    the member are confirmed accesses (with the lines), the rest only share the
    offset. Here max_results = functions to decompile (default 32, max 128) and
    timeout_sec bounds the whole call (default 120).

  Parameters:
    target_va / target_end_va: address (hex or symbol) or inclusive range
    target_text: text to find in stored strings (instead of target_va)
    field: Class::member (instead of target_va)
    max_results: references (default 200, max 1000); for field, functions
    pdb_path / pdb_force: as for decompile

## call_graph
Static call graph around a root function: callers, data references and a callee tree (PE/ELF/Mach-O; x86/x64/ARM64/ARM32).
  analyze(operation="call_graph", file_path="/path/to/binary", va="0x140001000")

  Output:
    Callers: functions that call the root (1 level). Tail jumps are marked;
      callers of a thunk that only jumps to the root are listed "via thunk".
    Referenced from data: vtable slots and pointer tables holding the root, for
      functions only called indirectly.
    Callees: tree to the requested depth; revisited nodes print "(already shown)".
    Not shown: direct calls to addresses that are no known function start (junk
      bytes behind opaque predicates).

  Reliability: each function's calls are collected by following its control
  flow, not a linear scan, so a boundary error cannot leak a neighbour's calls
  in. x64 PE with .pdata has exact function ranges. x86 PE, ELF and Mach-O take
  function starts from exports/symbols, call targets and the code layout, so
  obfuscated x86 code can still list junk calls.

  Parameters:
    va: root function, hex or symbol (required)
    count: callee depth (default 2, max 5)
    max_results: nodes to visit (default 200, max 500)

## instruction_search
Find x86/x64 instructions by operand, trace constants into calls or list selected instructions in matching functions.
  analyze(operation="instruction_search", file_path="/path/to/module.dll",
          mnemonic="MOV", register="R9D", immediate="0x327")
  analyze(operation="instruction_search", file_path="/path/to/module.dll",
          immediate="0x327", call_target="DeviceApi")   # calls receiving 0x327
  analyze(operation="instruction_search", file_path="/path/to/module.dll",
          displacement="0x10,0x20", group_by_function=true)  # functions using either field
  analyze(operation="instruction_search", file_path="/path/to/module.dll",
          register="RSP", displacement="0xf8")          # stack bases only when named

  analyze(operation="instruction_search", file_path="sample.exe",
          displacement="0x10,0x20", function_summary={"all_displacements":true,
          "show":"CALL,CMP", "limit":3, "entry_rvas":"1000-2000,3000-4000"})

  function_summary selects known functions by reached instructions only.
  Each row gives entry VA, RVA, size in bytes and first matching VA.
  all_displacements requires every listed offset in the same function;
  separate instructions can satisfy them. max_bytes includes split fragments.
  entry_rvas filters function starts by hex RVA intervals (end excluded).
  show lists examples from anywhere in each selected function, even before
  the match. limit applies per mnemonic (default 4, max 16). Omit show for
  addresses and sizes. Omit tracing options; immediate matches directly.
  Use group_by_function alone for counts including candidates and traces.

  No byte encoding is needed. Every hit names its function
  ("; in Class::Method+0x41") and is labelled:
    confirmed: an instruction start reached by control flow from a function start
    candidate: decodes validly but was not reached -- may be data or a misaligned decode

  Value tracing (trace_values, on by default when immediate is set) follows the
  value inside each function through registers, stack slots, read-only
  constants, arithmetic and switch cases, and reports the CALL / tail-call
  arguments it reaches; import calls print as dll!Function. A traced result is
  "confirmed" when it holds on every path and loop iteration, "possible" when on
  some. Unknown memory aliases and values returned by other functions are not
  guessed. x86 argument cleanup (ret N) of imports is read from the 32-bit DLL
  beside the binary or in SysWOW64; without it stale arguments of earlier calls
  can appear.
  trace_scope=seeded (default) traces only functions that hold the value;
  trace_scope=all also finds values computed from other constants (40*25, loop
  counters) and is several times slower. Repeat searches on the same file are
  served from a cache.

  Parameters:
    mnemonic: MOV, ADD, CALL, ... (case-insensitive)
    register: explicit GPR operand such as R9D, EAX or RCX; with displacement it
              matches the base/index of that memory operand
    immediate: hex or decimal value such as 0x327 or 807
    displacement: up to 16 comma-separated offsets. Any one matches [reg+offset]
                  (stack-pointer and RIP-relative bases excluded unless named)
    call_target: case-insensitive target symbol/address substring; needs
                 immediate, and defaults findings to call
    findings: all (default), call, or producer
    trace_values: default true when immediate is supplied
    trace_scope: seeded (default) or all
    max_output_chars: page budget (default 32768, minimum 256)
    result_offset: next row index printed by the previous page. Keep the filters and view unchanged.
    max_results: optional per-page row limit (max 1000)
    group_by_function: one row per function with its address and direct/trace counts
  The result reports total matches and rows shown. Partial analysis marks traces that may be incomplete.

## dataflow_search
Find where functions write, read, call, pass or return their arguments and fields; with va, where each register's value came from.
  analyze(operation="dataflow_search", file_path="/path/to/game.exe",
          findings="write", displacement="0x18")          # who stores an argument into [x+0x18]
  analyze(operation="dataflow_search", file_path="/path/to/game.exe",
          findings="call", group_by_function=true)       # functions calling through their arguments
  analyze(operation="dataflow_search", file_path="/path/to/game.exe",
          va="0x140012345")                             # crash address: register origins + that function

  Values are named after what the function received:
    arg1, arg2..  arguments (the header names the registers; x86 passes them on the stack)
    in_rbx        any other register at entry (in_ecx is the this of an x86 thiscall)
    [arg1+0x20]   the value read from that address; dword [..] a 4-byte read
    [[arg1]+0x10] a field of what arg1 points to; as a call target "(vtable slot 2)"
    stack-0x28    address of a local; (u32)x the low 32 bits of x
  Kinds (findings, comma list; default all):
    write      memory write whose address or value comes from the inputs
    read       memory read through an input-derived address
    call       call/jmp whose target comes from the inputs (callbacks, virtual calls)
    pass       call that receives a moved or derived input (arg2 as arg1, [arg1+8])
    return     RAX/EAX at ret is input-derived (a void function may leave one there)
    compare    cmp/test of an input-derived value
    recursion  direct call to itself; lists the arguments passed unchanged
  Call arguments list what the callee reads: a function of this binary, or
  an import read from its DLL beside the binary or in the system directory
  (x86 also: ret N, the caller's add esp). When that is unknown (indirect
  call, DLL not found) stack slots holding a value show as arg5?=: possibly
  an argument. An argument still holding its own entry value is not listed.
  [confirmed] holds on every path; [possible] only on some path or loop iteration.
  A value stored to memory and read back, or returned by another function, is
  not followed.

  Parameters:
    va: one function (any address inside it). At an address other than the
        entry, the output starts with the state before that instruction:
        each known register and each memory operand's address. At a crash
        address this names the field or argument a bad pointer came from
    findings: comma list of the kinds above
    displacement: field offset, e.g. 0x18; keeps findings mentioning +0x18
    register: inputs to keep, comma-separated: arg3 or a register (RDX means
              its entry value), e.g. "arg1,arg2"; omitted, every input
    call_target: target substring; keeps call, pass and recursion findings
    group_by_function: one row per function with counts per kind
    max_results, result_offset, max_output_chars: paging as instruction_search
  Without va every function is analysed; collection stops at 200000 findings.

## ret_search
List instruction sequences ending in ret, an indirect jmp/call or a system call with their effects, or decode a list of addresses.
  analyze(operation="ret_search", file_path="/path/to/module.dll", query="pop rcx")
  analyze(operation="ret_search", file_path="/path/to/module.dll",
          register="RCX", findings="ret")              # sequences that change RCX
  analyze(operation="ret_search", file_path="/path/to/module.dll",
          va="0x180012a4c, 0x18003f1b0, 0x180001234")  # what runs from each address
  analyze(operation="ret_search", file_path="/path/to/module.dll",
          base_addr="0x7ff812340000", va="0x7ff812352a4c")  # live addresses

  Terminators: ret and ret N; jmp/call through a register or [register+N]
  (not through a fixed address such as an import slot); syscall, sysenter,
  int 0x80 and int 0x2e.
  Sequences may start inside another instruction: every byte before a
  terminator is tried. Each row is printed once with its first address and a
  count (x12); [reached] starts at an instruction the code itself reaches
  (the printed address is a reached one when any is), [unreached] elsewhere
  (inside an instruction, padding or data).
  The effect, from a state where each register holds its own name and the
  stack holds stack[0x0], stack[0x8], ...:
    rcx=stack[0x0]       register set from the stack
    rax=[rcx+0x8]        loaded through a register; ? when not known
    [rax+0x10]=rcx       memory write
    sp+0x10              stack pointer after the sequence; sp=rax when it is replaced
    ret to stack[0x8]    where ret goes; jmp/call to rax or to [rcx+0x10]
  va: comma-separated addresses, for example the return addresses in a stack
      dump or a malware sample; each is decoded until a terminator, a branch
      or count. Image addresses as linked, or live ones with base_addr.

  Parameters:
    count: instructions before the terminator, default 6 (max 10); with va 16 (max 32)
    findings: comma list of ret, jmp, call, sys terminators
    register: only sequences that change this register
    base_addr: the module's load base in a running process; va is read and
               row addresses printed at it, operands keep image addresses
    query: substring of the instructions or the effect ("xchg rsp", "rcx=stack")
    reached_only: only starts the code reaches; drops sequences decoded from
                  inside instructions, padding, data or packed bytes
    max_results, result_offset, max_output_chars: paging as instruction_search
  Collection stops at 500000 distinct sequences.

## pe_read
Read little-endian records by PE address or raw file offset.
  analyze(operation="pe_read", file_path="sample.exe", output_format="json",
          reads=[{"rva":"0","types":"u16"},
                 {"rva":"0x2000","types":"i32,f32","count":8,"nonzero":true}])

  analyze(operation="pe_read", file_path="sample.exe", output_format="json",
          reads=[{"offset":512,"layout":"row","count":2,"stride":32,"fields":[
                    {"name":"item.id","type":"u16"},
                    {"name":"item.name","type":"utf8","offset":4,"length":20}]},
                 {"rva":"0x3000","layout":"row"}])

  Give 1-64 reads. Hex va/rva must fit in headers or one section. Integer
  offset reads file bytes only. Short reads fail. With from_result omit addresses:
  each read uses the next mapped row starting at result_index, in order.
  types: up to 16 fields (u8/i8, u16/i16, u32/i32, u64/i64, f32, f64).
  Or give fields with name and type. Dots nest JSON keys. Field offset is
  relative to the record, defaulting to the furthest field end. For bytes
  (hex output), utf8 or utf16le set length in bytes (1-4096, even for
  utf16le). For other charsets use {"name":"title","type":"text",
  "encoding":"cp949","length":32}. See strings. Text ends at NUL. stride defaults to record size. Reuse a
  layout by name in later reads without fields, types or stride.
  count defaults to 1. Limit 4096 values and 1 MiB including gaps. nonzero skips
  records whose bytes are all zero. Virtual section tails read as zero.
  JSON read and index are zero-based. values is an array for types or an
  object for fields. Raw reads return offset instead of va/rva.
  64-bit integers and nonfinite floats are strings. See results for paging.
  With from_result and one address-free read, use result_options={"source_rows":
  ["0","3-5"]} instead of result_index to apply it to up to 64 mapped or
  file-offset rows. Each reports source_index and values, skipped or error.
  A failed read sets partial. For other operations, use rows on a saved
  result to select a subset first, then from_result with the new ID.

## identify
Identify a file and summarize PE languages and resource kinds.
  analyze(operation="identify", file_path="sample.exe")
  JSON reports PE, ELF, Mach-O or unknown. See pe_tables for localized text.

## pe_tables
Select structured PE tables or compare matching rows between files.
  analyze(operation="pe_info", file_path="sample.exe",
          pe_options=["coff","optional","directories"], max_results=20)
  analyze(operation="bin_diff", file_path="old.exe", file_path_b="new.exe",
          pe_options=["sections","imports","exports","resources"])

  pe_options implies JSON. Choose all or any of dos, coff, optional,
  sections, directories, imports, delay, iat, exports, exceptions,
  relocations, tls, debug, load_config, certificates, resources, validation,
  clr, overview or translations. Filter by table/key or group by change.
  translations reads string blocks, dialogs, menus, manifests and messages.
  Compare language IDs using source and item. status is present, empty,
  missing or error. duplicate_of points to the first equal text in that
  language. Missing compares languages within each text resource type.
  bin_diff with pe_options=["translations"] compares by item and language.

  directories lists presence and size. Certificates use file offsets and
  report metadata only. Signature trust is unchecked. validation checks
  section and directory ranges. Read errors set partial and add diagnostics.
  clr identifies managed images and lists runtime, streams, assembly,
  references and types. bin_diff compares selected metadata by table/key
  and reports added, removed and changed rows with before/after values.
  Split large queries by table. See results for paging.

## pe_info
Parse PE headers (EXE/DLL): sections, imports with IAT slot VAs, exports and an RVA-to-file-offset table.
  analyze(operation="pe_info", file_path="/path/to/file.dll")
  analyze(operation="pe_info", file_path="/path/to/file.dll", section=".pdata")

  For structured tables and validation, see pe_tables.
  Also prints machine type, image base and entry point. Writable+executable
  sections are flagged. The import list pages with result_offset + max_results
  (default 500, max 100000); IAT slot VAs feed xref. Delay-loaded imports are
  listed with their slots too (30 per DLL); any import name works as xref
  target_va.

  Parameters:
    section: show one section. ".pdata" lists every RUNTIME_FUNCTION (start VA,
             end VA, size, unwind RVA); ".text" disassembles from the entry point
    rva: convert an RVA to a file offset (hex, e.g. "0x36A20")

## elf_info
Parse ELF headers: sections, program headers, imported libraries/symbols and dynamic exports.
  analyze(operation="elf_info", file_path="/path/to/binary")

  Also prints class, OS/ABI, type, machine and entry point. Writable+executable
  sections and segments are flagged.

  Parameters:
    section: show one section

## macho_info
Parse Mach-O binaries: load commands, segments, sections and imports (every architecture of a universal binary).
  analyze(operation="macho_info", file_path="/path/to/binary")

  Also prints CPU type, binary type and flags (PIE, DYLDLINK, ...). Segments
  show MaxProt/InitProt; writable+executable ones are flagged.

  Parameters:
    section: show one section

## strings
Extract printable strings with file offsets, PE VAs and an optional regex filter.
  analyze(operation="strings", file_path="/path/to/binary", min_length=6, pattern="(?i)error|warning", max_results=100)

  Output: offset (VA): "string". Pass the text to xref target_text to find the
  code that uses it.

  Parameters:
    pattern: regex on each printable run before max_results (max 512 bytes).
             Returns the full matching run. Use (?i) for case-insensitive search.
    max_output_chars / result_offset: character pages within max_results
    min_length: minimum string length (default 4)
    max_results: default 500, max 2000
    encoding: ascii (default), utf8, utf16le/be, utf32le/be, cp949 (euc-kr,
      uhc), shift_jis (cp932), euc-jp, gbk (gb2312), gb18030, big5 (cp950),
      windows-1250/1251/1252/1258/874, iso-8859-1 or koi8-r. Aliases use
      the same decoder and may accept extensions. Wide text starts aligned
      at the window start. For multiple candidates, try encoding="utf8,cp949"
      with search_options={"scripts":["Hangul","Kana"],"clean":true,"unique":true}.
      scripts accepts any listed script. clean requires letters or digits and
      rejects runs ending in bad bytes. unique keeps the first decoded value.
      Extended searches default to JSON. Equal spans and text share candidates.
      estimated means multiple charsets were tried. Check evidence and bytes.
    JSON includes encoding, chars and byte_length. Use search_options for
    the windows described under pattern_search. For frequencies, see
    result_options. With either option collection is capped at 2000 runs.

## hexdump
Dump raw bytes as hex + ASCII, 16 per line.
  analyze(operation="hexdump", file_path="/path/to/binary", offset=8192, length=512)

  Parameters:
    offset: file offset to start from (default 0)
    va: start address (hex or symbol) instead of offset
    length: bytes to dump (default 256, max 4096)

## pattern_search
Search for a hex byte pattern with ?? wildcards.
  analyze(operation="pattern_search", file_path="/path/to/binary", pattern="48 89 5C 24 ??")

  Bytes are space-separated hex; "??" matches any byte (the example matches
  mov [rsp+??], rbx). Results give the file offset, plus the VA for PE. Reads in
  chunks, so multi-GB files work.

  For bounded JSON searches use search_options:
    analyze(operation="pattern_search", file_path="sample.exe",
            pattern="M(Z)", search_options={"regex":true,"offset":0,"length":64})
    Choose integer offset (default 0), hex va/rva with length, or top-level
    section with optional mapped=true inside search_options for the virtual
    tail. Length in bytes, max 16 MiB. VA/RVA use the PE image.
    regex=true matches non-overlapping byte sequences. Use one character
    per byte, e.g. \\x00 for NUL. Captures give relative byte offsets, length
    and hex bytes. Up to 16 groups, 32 KiB per match and 4096 matches.
    Without regex, use the usual hex syntax. max_results pages saved rows.

  Parameters:
    pattern: hex byte pattern (required)
    max_results: default 100, max 500

## entropy
Shannon entropy of the file and of each section, to spot packed or encrypted regions.
  analyze(operation="entropy", file_path="/path/to/binary")

  Scale is 0-8 bits/byte: above 7 is compressed, encrypted or random; 5-7 is
  compiled code; 3-5 is text or simple code; below 3 is headers, tables or
  padding. A section above 7 in an otherwise normal binary suggests packing.
  Section boundaries come from PE/ELF/Mach-O headers; other files are measured
  in 4 KB blocks.

## overlay_detect
Check for data appended after the last section (PE/ELF/Mach-O).
  analyze(operation="overlay_detect", file_path="/path/to/file.exe")

  Reports the overlay's size and share of the file, a hex preview and what it
  looks like (ZIP, GZIP, RAR, 7z, embedded PE/ELF/Mach-O). Typical of packers,
  droppers and self-extracting archives.

## struct_layout
Lay a debug type over image memory (PE) member by member with values, or dump annotated pointer-sized slots.
  analyze(operation="struct_layout", file_path="/path/to/game.exe", va="g_world")
  analyze(operation="struct_layout", file_path="/path/to/game.exe", va="0x140050000", type_name="Player")

  With debug types (PDB, or MinGW DWARF): the global starting at va, or
  type_name laid over va, prints nested structures as dotted paths, bitfields
  extracted, enums named, pointers annotated, char arrays as strings and
  zero-filled aggregates as {0}. A va inside a global gets a note naming its
  start. Values are the image's initial data (.bss reads as zero), not a running
  process.
  Without a type: pointer-sized slots, each annotated with a symbol name,
  [code]/[data]/[rdata] or [null] -- for vtables and untyped data.

  Parameters:
    va: start address, hex or symbol (required)
    type_name: type to lay over va (default: the global at va)
    length: bytes to dump (default 64, max 512)
    pdb_path / pdb_force: as for decompile

## follow_ptr
Follow a chain of pointers in a PE image, naming the symbol or section at each step.
  analyze(operation="follow_ptr", file_path="/path/to/binary.exe", va="0x140050000", count=6)

  Output: [0] 0x140050000 (.rdata) -> 0x140060ABC (MyClass::vtable)
  Stops on null, an unmapped address, the depth limit or a revisited address.

  Parameters:
    va: start address, hex or symbol (required)
    count: maximum depth (default 4, max 10)

## rtti_dump
Read the MSVC RTTI of one vtable: class name and base classes (PE, x86/x64).
  analyze(operation="rtti_dump", file_path="/path/to/binary.exe", va="0x140050000")

  Prints the mangled and demangled class name (std::bad_exception) and the base
  class list with displacements. Get vtable addresses from vtable_scan.

  Parameters:
    va: vtable address, hex or symbol (required)

## vtable_scan
List every MSVC vtable with RTTI in a PE's .rdata, with demangled class names.
  analyze(operation="vtable_scan", file_path="/path/to/binary.exe")

  No parameters. Use it to map the classes of a binary, then rtti_dump a vtable
  for its hierarchy and struct_layout/xref to see its slots and users.

## annotation_set / annotation_list / annotation_delete
Save, list and delete your own labels/comments on instructions, functions and decompiled C lines (separate SQLite DB).
  analyze(operation="annotation_set", file_path="/path/to/sample.exe", rva="0x1234",
          subject="rax", comment="User pointer returned here")
  analyze(operation="annotation_list", file_path="/path/to/sample.exe", query="User")
  analyze(operation="annotation_delete", file_path="/path/to/sample.exe",
          annotation_id="<id from set/list>", expected_revision="<revision>")

  Saved notes print inside disassemble and decompile output with their status,
  ID and revision (at most 500 per output; annotation_list reads the rest).
  They are your assertions: the engine renames, retypes and verifies nothing.

  Database: pass the SAME annotations_path to every annotation operation and to
  the disassemble/decompile calls that should show the notes. Omitted, it is
  <user config dir>/agent-tool/analysis-annotations.sqlite globally or
  .agent-tool/annotations.sqlite under a local root. Reads never create
  it. Records are scoped by the binary's SHA-256: a moved or copied file keeps
  its notes, a modified build does not inherit them. Keep private notes outside
  tracked/public files.

  Fields:
    annotation_kind: instruction (default), function (entry VA) or decompile (C line)
    va (hex or symbol) or rva (PE, module-relative): the anchor
    subject: register/operand/variable the note is about, at this anchor only
    label / comment: at least one required (max 256 / 8192 UTF-8 bytes)
    annotation_status: hypothesis (default), confirmed or rejected
    evidence: up to 16 of {kind: static|runtime|user, detail (required), va, source}
    provenance: where the judgment came from (max 512 bytes)

  C-line note: decompile with line_numbers=true, then pass its L number and code_hash:
    analyze(operation="annotation_set", file_path=..., va="handler",
            annotation_kind="decompile", line=3, code_hash="<64 hex chars>",
            anchor_text="<that raw C line>", comment="Checks user flags")
  When the C later changes (new PDB or decompiler result) the note is not moved
  to another line: it shows as needs_review at the function header until you
  re-anchor it with annotation_suggest, which needs anchor_text.

  Update and delete take annotation_id + expected_revision from set/list. A
  stale revision is a conflict and never overwrites: list again, then retry.
  Set without an ID creates a note; an occupied anchor is rejected.
  An update keeps omitted fields. To clear a field or move the anchor use
  annotation_patch (label, comment, subject, annotation_status, annotation_kind,
  va, rva, line, code_hash, evidence, provenance, anchor_text; "" / [] / line=0
  clear; patch values override top-level ones):
    analyze(operation="annotation_set", file_path=..., annotation_id="<id>",
            expected_revision="1", annotation_patch={"comment":"Confirmed","label":""})

  List filters: annotation_id, va/rva, annotation_kind, subject,
  annotation_status, query (literal substring of label, comment, subject,
  provenance or evidence; ASCII case folding). max_results defaults to 50
  (max 200); continue with result_offset = next_result_offset.
  A committed write is never reported as failed because of max_output_chars: it
  returns a short receipt (saved=true, annotation_id, revision, details_omitted=true).

## annotation_batch / annotation_suggest
Apply up to 32 annotation set/delete items in one call; suggest where a C-line note belongs after the C changed.
  analyze(operation="annotation_batch", file_path="/path/to/sample.exe",
          batch=[{"operation":"set","rva":"0x1234","comment":"User pointer",
                  "provenance":"manual analysis",
                  "evidence":[{"kind":"static","va":"0x140001230",
                               "detail":"Return used as context"}]},
                 {"operation":"delete","annotation_id":"<id>","expected_revision":"1"}])
  Items take the annotation_set / annotation_delete fields; file_path and
  annotations_path are per call, not per item. NOT a transaction: each item
  commits on its own and gets an indexed success/revision/conflict receipt, so
  read every receipt. On cancellation completed items stay saved and the rest
  are marked failed. max_output_chars must be at least 768*items+256 (the
  default covers 32).

  analyze(operation="annotation_suggest", file_path="/path/to/sample.exe",
          annotation_id="<C-note ID>")
  Read-only. Returns the current code_hash, expected_revision,
  requires_confirmation and up to 3 candidates (line, anchor_text, score,
  reason) in the same function. Equal top scores are ambiguous, and a note saved
  without anchor_text cannot be matched: choose the line yourself. The note is
  never moved for you; apply the choice with
    analyze(operation="annotation_set", file_path=..., annotation_id="<id>",
            expected_revision="<from suggest>",
            annotation_patch={"line":N,"code_hash":"<current hash>","anchor_text":"<raw C line>"})

## imphash
Compute the PE import hash (MD5 of the normalized import table) for classification.
  analyze(operation="imphash", file_path="/path/to/file.exe")

  Binaries built from the same source share an imphash (the VirusTotal/MISP
  convention). Prints the hash and the first 20 normalized imports (dll.function).

## rich_header
Parse the PE Rich header: which compiler/linker/assembler versions built the object files.
  analyze(operation="rich_header", file_path="/path/to/file.exe")

  Useful for attribution and build-environment identification; includes the
  Rich header MD5 for clustering.

## resource_info
List PE resources and version information.
  analyze(operation="resource_info", file_path="/path/to/file.exe")

  Resource type counts (RT_ICON, RT_VERSION, RT_MANIFEST, ...), entries with
  type, ID, language and size, and the version strings (CompanyName,
  ProductName, FileVersion, ...).

## dwarf_info
Summarize DWARF debug info (PE/ELF/Mach-O): compilation units and functions with address ranges.
  analyze(operation="dwarf_info", file_path="/path/to/binary")

  Also counts variables/parameters and types. "Binary appears stripped" means
  there is no DWARF; decompile and type_info use DWARF automatically when present.

## bin_diff
Compare two files byte by byte and list the differing offsets.
  analyze(operation="bin_diff", file_path="/path/to/file_a", file_path_b="/path/to/file_b")

  For structured PE changes, pass pe_options. See pe_tables.
  Reports both sizes, each difference (offset, byte in A, byte in B) and the
  total count -- for finding patched bytes or comparing versions.

  Parameters:
    file_path_b: second file (required)
    max_results: differences to show (default 100, max 500)`
}
