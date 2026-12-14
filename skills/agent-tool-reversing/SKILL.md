---
name: agent-tool-reversing
description: Use agent-tool MCP for native PE, ELF and Mach-O analysis. Find references, trace values, decompile or disassemble functions, interpret crash addresses and check live process state.
---

# Native binary analysis with agent-tool

Use `analyze` directly when exposed. Otherwise describe just the operation
you need, then call it through `toolbox` as shown here.

    toolbox(operation="describe", tool="analyze", compact=true, tool_operation="disassemble")
    toolbox(operation="call", tool="analyze", arguments={...})

Read `agent_tool_help(topic="analyze/<operation>")` for version-specific options.

## Choose a starting point

| Evidence or goal | First call |
|---|---|
| Unknown image | `pe_info`, `elf_info` or `macho_info` for architecture, image base, sections and imports |
| Known message or partial name | `xref target_text=` for uses, `strings pattern=` for regex matches |
| Address or imported API | `xref target_va=` with the address, symbol or IAT slot |
| PE data | `hexdump` for bytes, `struct_layout` for debug types, `pe_read` for typed records or arrays. Check `analyze/pe_read` for layout support. |
| Byte signature | `pattern_search` |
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

Prefer agent-tool's native analysis operations for one-off binary analysis.
Before writing a separate script or using an external disassembler, check
the relevant operation's help if coverage is unclear. Use JSON output and
saved results when they simplify filtering, aggregation or follow-up analysis.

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

## Reuse work

Keep the default output for reading. For filtering, paging or chaining,
request `output_format="json"` on the first call. Read `analyze/results`
for address formats and row fields.

- To read the next page, pass `result_id` and copy `next_offset` into
  `result_offset`. Check `partial` before claiming coverage.
- For another analysis, pass the ID as `from_result`. Use `result_index` for one
  addressed row in `disassemble`. Search the saved function set with
  `instruction_search` or `dataflow_search`, or send entries to `decompile`.
  For `pe_read`, omit addresses in `reads` to take consecutive mapped rows from `result_index`.
  Reuse the same file and session. Rerun the source query if the ID expires.

## Verify and report

Use `memtool` for live reads and `debug` to check which path ran. Get permission before
running an unknown sample. Only change process state when authorized.

Report the function, address and evidence. Separate inference from static
and runtime observations. For durable findings use `annotation_set` or
`annotation_batch` with evidence and status. Keep the same `annotations_path`
when reading annotated code.
