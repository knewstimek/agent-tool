---
name: agent-tool-reversing
description: Use agent-tool for PE, ELF and Mach-O analysis, decompilation, SSA value tracing, crash review, text and resource comparisons, and saved analysis projects.
---

# Native binary analysis with agent-tool

Use `analyze` directly when exposed. Otherwise use `toolbox` per operation.

    toolbox(operation="describe", tool="analyze", compact=true, tool_operation="disassemble")
    toolbox(operation="call", tool="analyze", arguments={...})

Skip unsupported options. For errors or missing details, fetch
`agent_tool_help(topic="analyze/<section>")` once and reuse it.

## Resume a project

    {"operation":"project","project":{"name":"demo","action":"open"}}

Skip projects for one-off calls. Open before creating. For local storage,
repeat `project={"storage":"local"}` on every call (default global).
Register file_path and optional annotations_path, then index the returned
member. Re-register to refresh links. For mixed text index both versions
with encoding="utf8,cp949" and the same min_length. Check result_status
and compare proposals before reusing findings. Use batch for shared reads,
search for evidence and put for findings. See analyze/project.

## Choose a starting point

| Evidence or goal | First call |
|---|---|
| Unknown image | `identify`, then `pe_info`, `elf_info` or `macho_info`. |
| Known message or partial name | `xref target_text=` for uses, `strings pattern=` for regex matches |
| Address, symbol or IAT slot | `xref target_va=` |
| PE data | `hexdump` for bytes, `struct_layout` for debug types, `pe_read` for typed records or arrays. |
| PE metadata, CLR or versions | `pe_info` with `pe_options`. Compare with `bin_diff` and `file_path_b`. |
| Byte signature | `pattern_search` for hex, `search_options` for byte regex or section reads |
| Constant | `instruction_search immediate=` to trace uses, `trace_values=false` for direct hits |
| Struct field | `xref field="Class::member"` with debug types, otherwise `instruction_search displacement=` |
| Argument flow or register origin | `dataflow_search` with a field offset or the instruction VA |
| C++ class | `vtable_scan`, then `rtti_dump` or `struct_layout` |
| Crash address | Convert to image coordinates, then `function_at` on PE. Verify heuristic starts against the listing |

For a live VA subtract the module base from `debug modules` to get the RVA.
For stack samples use `ret_search` with `base_addr`. Pass generated names
like sub_140001000 as hex VAs. File offsets address on-disk bytes.

## Narrow the result

- Batch x86 spans with `disassemble ranges` and per-range include/exclude.
- In `instruction_search`, comma-separated displacements match any offset.
  For both fields and calls use `displacement="0x10,0x20"` with
  `function_summary={"all_displacements":true,"show":"CALL","limit":3}`.
  Summaries cover reached instructions. Check an empty result with ordinary search.
- For x86/x64 PE or ELF, use `decompile` for C. Set `decompile_mode` to
  `summary` for counts, `cfg` for branches or `pcode` for individual operations.
  Verify surprising C against disassembly. Use `type_info` for missing types.
- For one function's SSA, use `decompile_mode="dataflow"` with a small count
  and JSON output. Use `dataflow_search` to search across functions.
  Reuse value_id in `query="origin #12"` or use def, uses or value (both).
  Clear mnemonic and reset offset when switching. Keep IDs within that function.
  Use `query="links"` for inferred arguments and returns. Its IDs are separate.
- Check confidence, review_reasons and unresolved operands. On failure inspect
  failed_stage and partial. For slow calls use decompile_profile=true.
  See analyze/decompile. For repeated full-image C searches use decompile-all.

## Query and reuse results

Add `file_path` to one example and adapt the values. These options imply JSON.

    {"operation":"identify"}

    {"operation":"pe_info","pe_options":["optional","directories","clr"],"max_results":10}
    {"operation":"pe_read","reads":[{"rva":"0","types":"u16"},{"offset":60,"fields":[{"name":"header","type":"u32"}]}],"result_options":{"select":["index","values"]}}
    {"operation":"pattern_search","pattern":"M(Z)","search_options":{"regex":true,"offset":0,"length":64}}
    {"operation":"strings","encoding":"utf8,cp949","search_options":{"clean":true,"unique":true},"max_results":5}
    {"operation":"strings","result_options":{"filter":[{"field":"chars","op":"ge","value":"8"}],"group_by":["value"],"sort":["-count"],"top":5}}
    {"operation":"pe_info","pe_options":["sections"],"result_options":{"derive":[{"name":"kib","op":"convert","args":["raw_size","=B","=KiB"]}],"aggregate":["median:kib","p95:kib"]}}

Use `search_options.scripts=["Hangul","Kana"]` for language-specific runs.
Check candidate encodings and byte offsets. Omit unique for counts.
Compare PE translations by source, item, language and status. Distinguish
missing, empty and unreadable entries.

Use count and byte stride for arrays. For fixed text use
`{"name":"title","type":"text","encoding":"cp949","length":32}`.
In derive args prefix literals with =. Verify time units and source zone.

- Request `output_format="json"` for reusable rows. Use
  `result_options={"summary":true}` for the ID and totals only.
- Page a result_id with result_offset=next_offset. Check partial for coverage.
  Apply result_options to the ID to query all pages.
- Pass from_result to reuse function sets. Add result_index for one disassembly
  address. For pe_read use `result_options={"source_rows":["0","2-4"]}`.
  Check source_index and error. Rerun expired queries in the same session.

## Combine or keep results

To match two result sets, repeat the left operation with its `result_id`
and `result_options={"join":"left","other":"<right ID>","keys":["offset"]}`.
Use the same session, files and address format. Choose inner for matches
only. Duplicate keys expand. Check partial, left_index and right_index.
Filter or derive with paths like `right.value`.

    {"operation":"result_store","store":{"action":"list"}}

Use the same file_path. Session IDs expire. For requested persistence,
pass result_id with `store={"action":"save","name":"titles"}`. Use load by
name to get a fresh ID. For a reusable layout save one address-free read
with kind=layout and reuse it as `saved_layout` inside a read.
Export all rows with result_id and `store={"action":"export","output":"titles.jsonl"}`
or a new CSV path. Confirm the row count and partial flag.

## Verify and report

Use `memtool` for live reads and `debug` to check which path ran. Get permission before
running an unknown sample. Only change process state when authorized.

Report the function, address and evidence. Separate inference from static
and runtime observations. For durable findings use `annotation_set` or
`annotation_batch` with evidence and status. Keep the same `annotations_path`
when reading annotated code.
