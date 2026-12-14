---
name: agent-tool-reversing
description: Use agent-tool MCP for PE, ELF and Mach-O analysis, multilingual text, resource comparisons, saved results, statistics and versioned analysis projects. Find references, trace values, decompile or disassemble functions, interpret crash addresses and check live process state.
---

# Native binary analysis with agent-tool

Use `analyze` directly when exposed. Otherwise describe just the operation
you need, then call it through `toolbox` as shown here.

    toolbox(operation="describe", tool="analyze", compact=true, tool_operation="disassemble")
    toolbox(operation="call", tool="analyze", arguments={...})

Use the examples below when the schema supports them. Only fetch
`agent_tool_help(topic="analyze/<section>")` for a missing detail or an error.
Reuse that section. On older servers skip absent options.

## Resume a project

    {"operation":"project","project":{"name":"demo","action":"open"}}

Open the requested project first. Use files and lookup before rebuilding.
For new work create once, then register with file_path and optional
annotations_path. Repeat register to refresh notes and saved result links.
Use the returned member for index. For mixed text pass top-level
encoding="utf8,cp949" to index both versions with the same min_length.
Use batch for shared reads, search for evidence, put for findings or progress.
Review compare proposals and result_status before reusing prior findings.
See analyze/project for details. Skip projects for one-off calls.

## Choose a starting point

| Evidence or goal | First call |
|---|---|
| Unknown image | `identify` for format, architecture and PE languages. Follow with `pe_info`, `elf_info` or `macho_info`. |
| Known message or partial name | `xref target_text=` for uses, `strings pattern=` for regex matches |
| Address or imported API | `xref target_va=` with the address, symbol or IAT slot |
| PE data | `hexdump` for bytes, `struct_layout` for debug types, `pe_read` for typed records or arrays. |
| Structured PE metadata, CLR or version differences | `pe_info` with `pe_options`. Compare with `bin_diff` and `file_path_b`. |
| Byte signature | `pattern_search` for hex, `search_options` for bounded byte regex or section reads. Use `strings` for printable runs. |
| Constant | `instruction_search immediate=` to trace uses, `trace_values=false` for direct hits |
| Struct field | `xref field="Class::member"` with debug types, otherwise `instruction_search displacement=` |
| Argument flow or register origin | `dataflow_search` with a field offset or the instruction VA |
| C++ class | `vtable_scan`, then `rtti_dump` or `struct_layout` |
| Crash address | Convert to image coordinates, then `function_at` on PE. Verify heuristic starts against the listing |

Use `rva` for image-relative addresses and `offset` for on-disk bytes.
For a live VA, get the module base with `debug modules` and subtract it
from the live VA. For a stack sample, `ret_search` accepts live addresses
with `base_addr`. Pass generated names like `sub_140001000` as hex VAs.

## Narrow the result before reading it

For one-off analysis, try the relevant native operation before scripting.

- For known x86 spans, use one `disassemble ranges` call with per-range
  `include`, `exclude` and `before`. Use `show_bytes` for exact encodings.
- To find functions across an image, use `instruction_search`. Comma-separated
  displacements match any offset. Use `group_by_function` for counts.
  To require both fields and see calls anywhere in each matching function,
  use `displacement="0x10,0x20"` with
  `function_summary={"all_displacements":true,"show":"CALL","limit":3}`.
  This view uses reached instructions. Check candidate hits separately
  in the ordinary search before drawing conclusions from an empty summary.
- Read logic with `decompile` (up to 16 related entries per call). Use
  `call_graph` to choose neighbours and `type_info` for missing types.
  Check surprising C against the instructions. High entropy or a failed
  decode alone cannot establish packing or obfuscation.
- For repeated full-image C searches, build a corpus once with
  `agent-tool decompile-all`. For a few functions, keep the query scoped.

## Query and reuse results

Add `file_path` to one example and adapt the values. These options imply JSON.

    {"operation":"identify"}

    {"operation":"pe_info","pe_options":["optional","directories","clr"],"max_results":10}
    {"operation":"pe_read","reads":[{"rva":"0","types":"u16"},{"offset":60,"fields":[{"name":"header","type":"u32"}]}],"result_options":{"select":["index","values"]}}
    {"operation":"pattern_search","pattern":"M(Z)","search_options":{"regex":true,"offset":0,"length":64}}
    {"operation":"strings","encoding":"utf8,cp949","search_options":{"clean":true,"unique":true},"max_results":5}
    {"operation":"strings","result_options":{"filter":[{"field":"chars","op":"ge","value":"8"}],"group_by":["value"],"sort":["-count"],"top":5}}
    {"operation":"pe_info","pe_options":["sections"],"result_options":{"derive":[{"name":"kib","op":"convert","args":["raw_size","=B","=KiB"]}],"aggregate":["median:kib","p95:kib"]}}

For language-specific runs add `"scripts":["Hangul","Kana"]` inside
`search_options`. Check candidates and byte offsets before trusting an
estimate. Omit unique for counts. For PE UI text use
`pe_options=["translations"]` and compare source, item, language and status.
Missing, empty and unreadable entries differ.

For arrays add `count` and byte `stride` inside a read. To decode a fixed
field use `{"name":"title","type":"text","encoding":"cp949","length":32}`.
In derive args use paths for columns and = for literals. Convert times only
when unit and source zone are known. For other operations
request `output_format="json"` to save rows. Use `result_options={"summary":true}`
to keep only the ID and totals in the response. Add `result_options` to a
saved `result_id` to query all its pages and get a new ID.

- To read the next page, pass `result_id` and copy `next_offset` into
  `result_offset`. Check `partial` before claiming coverage.
- For another analysis, pass the ID as `from_result`. Use `result_index` for one
  addressed row in `disassemble`. Search the saved function set with
  `instruction_search` or `dataflow_search`, or send entries to `decompile`.
  For selected rows use `pe_read`, `reads=[{"types":"u16"}]` and
  `result_options={"source_rows":["0","2-4"]}`. Check `source_index` and `error`.
  Reuse the same file and session. Rerun the source query if the ID expires.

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
