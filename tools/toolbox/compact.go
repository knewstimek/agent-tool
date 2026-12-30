package toolbox

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type operationShape struct {
	fields             []string
	required           []string
	requiresConnection bool
	requiresCommand    bool
}

var connectionFields = []string{
	"remote_root", "remote_shell",
	"connection_profile", "connection_id", "host", "port", "user", "password",
	"key_file", "passphrase", "use_agent", "host_key_check", "jump_host",
	"jump_port", "jump_user", "jump_password", "jump_key_file", "jump_passphrase",
}

func fileOnlyAnalyzeShape() operationShape {
	return operationShape{
		fields:   []string{"operation", "file_path"},
		required: []string{"operation", "file_path"},
	}
}

var compactOperationShapes = map[string]map[string]operationShape{
	"analyze": {
		"disassemble": {
			fields:   []string{"operation", "file_path", "offset", "va", "ranges", "count", "stop_at_ret", "show_bytes", "mode", "base_addr", "arch", "annotations_path", "max_output_chars", "result_offset"},
			required: []string{"operation", "file_path"},
		},
		"instruction_search": {
			fields:   []string{"operation", "file_path", "mnemonic", "register", "immediate", "displacement", "call_target", "findings", "trace_values", "trace_scope", "max_results", "result_offset", "max_output_chars", "group_by_function", "function_summary"},
			required: []string{"operation", "file_path"},
		},
		"dataflow_search": {
			fields:   []string{"operation", "file_path", "va", "findings", "displacement", "register", "call_target", "max_results", "result_offset", "max_output_chars", "group_by_function"},
			required: []string{"operation", "file_path"},
		},
		"ret_search": {
			fields:   []string{"operation", "file_path", "va", "base_addr", "count", "findings", "register", "query", "reached_only", "max_results", "result_offset", "max_output_chars"},
			required: []string{"operation", "file_path"},
		},
		"pe_read":      {fields: []string{"operation", "file_path", "reads", "max_results"}, required: []string{"operation", "file_path"}},
		"project":      {fields: []string{"operation", "project", "file_path", "annotations_path", "encoding", "max_results", "result_offset", "max_output_chars"}, required: []string{"operation", "project"}},
		"result_store": {fields: []string{"operation", "file_path", "file_path_b", "reads", "result_id", "store", "result_offset", "max_results", "max_output_chars"}, required: []string{"operation", "file_path", "store"}},
		"identify":     fileOnlyAnalyzeShape(),
		"pe_info": {
			fields:   []string{"operation", "file_path", "section", "pe_options", "rva", "result_offset", "max_results", "max_output_chars"},
			required: []string{"operation", "file_path"},
		},
		"elf_info":       {fields: []string{"operation", "file_path", "section"}, required: []string{"operation", "file_path"}},
		"macho_info":     {fields: []string{"operation", "file_path", "section"}, required: []string{"operation", "file_path"}},
		"strings":        {fields: []string{"operation", "file_path", "min_length", "max_results", "encoding", "pattern", "section", "search_options", "result_offset", "max_output_chars"}, required: []string{"operation", "file_path"}},
		"hexdump":        {fields: []string{"operation", "file_path", "offset", "va", "length"}, required: []string{"operation", "file_path"}},
		"pattern_search": {fields: []string{"operation", "file_path", "pattern", "max_results", "section", "search_options"}, required: []string{"operation", "file_path", "pattern"}},
		"entropy":        fileOnlyAnalyzeShape(),
		"resource_info":  fileOnlyAnalyzeShape(),
		"imphash":        fileOnlyAnalyzeShape(),
		"rich_header":    fileOnlyAnalyzeShape(),
		"overlay_detect": fileOnlyAnalyzeShape(),
		"dwarf_info":     fileOnlyAnalyzeShape(),
		"vtable_scan":    fileOnlyAnalyzeShape(),
		"bin_diff":       {fields: []string{"operation", "file_path", "file_path_b", "pe_options", "max_results"}, required: []string{"operation", "file_path", "file_path_b"}},
		"xref":           {fields: []string{"operation", "file_path", "target_va", "target_end_va", "target_text", "field", "max_results", "timeout_sec", "pdb_path", "pdb_force"}, required: []string{"operation", "file_path"}},
		"function_at":    {fields: []string{"operation", "file_path", "va", "count", "pdb_path", "pdb_force"}, required: []string{"operation", "file_path", "va"}},
		"decompile":      {fields: []string{"operation", "file_path", "va", "decompile_mode", "decompile_profile", "query", "mnemonic", "offset", "count", "timeout_sec", "pdb_path", "pdb_force", "max_output_chars", "result_offset", "annotations_path", "line_numbers", "assume_branches", "noreturn_verify", "il2cpp_signatures"}, required: []string{"operation", "file_path"}},
		"annotation_set": {
			fields:   []string{"operation", "file_path", "annotations_path", "annotation_id", "expected_revision", "annotation_patch", "evidence", "provenance", "anchor_text", "annotation_kind", "va", "rva", "label", "comment", "subject", "annotation_status", "line", "code_hash", "pdb_path", "pdb_force", "max_output_chars"},
			required: []string{"operation", "file_path"},
		},
		"annotation_batch":   {fields: []string{"operation", "file_path", "annotations_path", "batch", "max_output_chars", "pdb_path", "pdb_force"}, required: []string{"operation", "file_path", "batch"}},
		"annotation_suggest": {fields: []string{"operation", "file_path", "annotations_path", "annotation_id", "pdb_path", "pdb_force", "timeout_sec", "max_output_chars"}, required: []string{"operation", "file_path", "annotation_id"}},
		"annotation_list": {
			fields:   []string{"operation", "file_path", "annotations_path", "annotation_id", "annotation_kind", "va", "rva", "subject", "annotation_status", "query", "max_results", "result_offset", "max_output_chars", "pdb_path", "pdb_force"},
			required: []string{"operation", "file_path"},
		},
		"annotation_delete": {
			fields:   []string{"operation", "file_path", "annotations_path", "annotation_id", "expected_revision", "max_output_chars"},
			required: []string{"operation", "file_path", "annotation_id", "expected_revision"},
		},
		"type_info":     {fields: []string{"operation", "file_path", "type_name", "pdb_path", "pdb_force", "max_output_chars", "result_offset"}, required: []string{"operation", "file_path", "type_name"}},
		"call_graph":    {fields: []string{"operation", "file_path", "va", "count", "max_results"}, required: []string{"operation", "file_path", "va"}},
		"follow_ptr":    {fields: []string{"operation", "file_path", "va", "count", "pdb_path", "pdb_force"}, required: []string{"operation", "file_path", "va"}},
		"rtti_dump":     {fields: []string{"operation", "file_path", "va"}, required: []string{"operation", "file_path", "va"}},
		"struct_layout": {fields: []string{"operation", "file_path", "va", "type_name", "length", "pdb_path", "pdb_force"}, required: []string{"operation", "file_path", "va"}},
	},
	"copy": {
		"copy": {
			fields:   []string{"source", "destination", "overwrite", "dry_run"},
			required: []string{"source", "destination"},
		},
	},
	"mysql": {
		"profile": {fields: []string{"connection_profile", "ssh_profile", "query", "timeout_sec", "max_rows", "max_columns", "max_value_chars", "max_output_chars"}, required: []string{"connection_profile", "query"}},
		"query": {
			fields:   []string{"ssh_profile", "host", "port", "user", "password", "database", "query", "timeout_sec", "tls", "max_rows", "max_columns", "max_value_chars", "max_output_chars"},
			required: []string{"host", "user", "query"},
		},
	},
	"ssh": {
		"tunnel_open":  {fields: []string{"operation", "connection_profile", "mode", "targets", "listen_port", "ttl_sec", "timeout_sec"}, required: []string{"operation", "connection_profile", "mode", "targets"}},
		"tunnel_close": {fields: []string{"operation", "tunnel_id"}, required: []string{"operation", "tunnel_id"}},
		"tunnel_list":  {fields: []string{"operation"}, required: []string{"operation"}},
		"execute": {
			fields:             append(append([]string{}, connectionFields...), "operation", "command", "powershell_script", "timeout_sec", "max_output_chars", "output_mode", "quiet", "echo_command", "result_only"),
			requiresCommand:    true,
			requiresConnection: true,
		},
	},
	"httpreq": {
		"request":      {fields: []string{"operation", "url", "method", "headers", "body", "content_type", "timeout_sec", "max_response_kb", "connection_profile", "profile_kind", "ssh_profile", "proxy_url", "no_doh", "no_ech"}, required: []string{"url", "method"}},
		"sse_open":     {fields: []string{"operation", "url", "method", "headers", "body", "content_type", "connection_profile", "profile_kind", "ssh_profile", "ttl_sec", "timeout_sec", "max_response_kb"}, required: []string{"operation", "url"}},
		"ws_open":      {fields: []string{"operation", "url", "headers", "connection_profile", "profile_kind", "ssh_profile", "ttl_sec", "timeout_sec", "max_response_kb"}, required: []string{"operation", "url"}},
		"webhook_open": {fields: []string{"operation", "connection_profile", "ttl_sec"}, required: []string{"operation", "connection_profile"}},
		"read":         {fields: []string{"operation", "stream_id", "timeout_sec"}, required: []string{"operation", "stream_id"}},
		"send":         {fields: []string{"operation", "stream_id", "body", "timeout_sec"}, required: []string{"operation", "stream_id", "body"}},
		"close":        {fields: []string{"operation", "stream_id"}, required: []string{"operation", "stream_id"}},
		"list":         {fields: []string{"operation"}, required: []string{"operation"}},
		"openapi":      {fields: []string{"operation", "url", "filter", "headers", "connection_profile", "profile_kind", "ssh_profile", "max_response_kb"}, required: []string{"operation", "url"}},
	},
	"ssh_key": {
		"convert": {
			fields:   []string{"operation", "input_path", "output_path", "output_format", "input_passphrase", "output_passphrase", "comment", "overwrite"},
			required: []string{"input_path", "output_path", "output_format"},
		},
		"generate": {
			fields:   []string{"operation", "output_path", "key_type", "output_format", "output_passphrase", "comment"},
			required: []string{"operation", "output_path"},
		},
	},
	"sftp": {
		"upload": {
			fields:             append(append([]string{}, connectionFields...), "operation", "local_path", "remote_path", "overwrite", "quiet", "result_only"),
			required:           []string{"operation", "local_path", "remote_path"},
			requiresConnection: true,
		},
		"upload_many": {
			fields:             append(append([]string{}, connectionFields...), "operation", "uploads", "overwrite", "quiet", "result_only"),
			required:           []string{"operation", "uploads"},
			requiresConnection: true,
		},
	},
	"wintool": {
		"screenshot": {fields: []string{"operation", "hwnd", "save_path"}, required: []string{"operation", "hwnd"}},
		"clipboard":  {fields: []string{"operation", "save_path"}, required: []string{"operation"}},
	},
}

func compactProjectFields(fields map[string]any) {
	for key, description := range map[string]string{
		"file_path":        "Binary for register.",
		"encoding":         "index or batch: comma-separated charsets.",
		"annotations_path": "Existing annotations for register.",
		"max_results":      "Page rows, default 50, max 500.",
		"result_offset":    "Next row index.",
		"max_output_chars": "Output budget, 512-131072.",
		"project":          "See analyze/project for actions and examples.",
	} {
		if p, ok := fields[key].(map[string]any); ok {
			p["description"] = description
		}
	}
	p, _ := fields["project"].(map[string]any)
	opts, _ := p["properties"].(map[string]any)
	record, _ := opts["record"].(map[string]any)
	props, _ := record["properties"].(map[string]any)
	if props != nil {
		props["layout"] = map[string]any{"type": "object", "description": "A pe_read layout without an address."}
	}
}

func compactInputSchema(encoded []byte, tool, operation string) ([]byte, error) {
	var schema map[string]any
	if err := json.Unmarshal(encoded, &schema); err != nil {
		return nil, err
	}
	properties, _ := schema["properties"].(map[string]any)
	if properties == nil {
		return nil, fmt.Errorf("schema has no object properties")
	}

	operation = strings.ToLower(strings.TrimSpace(operation))
	shape, hasShape := compactOperationShapes[tool][operation]
	if operation != "" && !hasShape {
		available := make([]string, 0, len(compactOperationShapes[tool]))
		for name := range compactOperationShapes[tool] {
			available = append(available, name)
		}
		sort.Strings(available)
		if len(available) == 0 {
			return nil, fmt.Errorf("tool %q has no operation-specific compact schema", tool)
		}
		return nil, fmt.Errorf("compact schema for %s operation %q is unavailable (available: %s)", tool, operation, strings.Join(available, ", "))
	}

	result := map[string]any{"type": "object"}
	filtered := make(map[string]any)
	if hasShape {
		if tool == "analyze" && operation != "project" && operation != "result_store" {
			filtered["output_format"] = properties["output_format"]
			if !strings.HasPrefix(operation, "annotation_") {
				for _, key := range []string{"address_format", "result_id", "max_output_chars", "result_offset"} {
					filtered[key] = properties[key]
				}
				if _, ok := properties["result_options"]; ok {
					desc := "Filter, select, group, sort or combine JSON rows. See analyze/result_options."
					if operation == "pe_read" {
						desc += " Use source_rows with from_result."
					}
					filtered["result_options"] = map[string]any{"type": "object", "description": desc}
				}
				switch operation {
				case "disassemble", "dataflow_search", "ret_search", "hexdump", "xref", "function_at", "decompile", "call_graph", "follow_ptr", "rtti_dump", "struct_layout":
					filtered["rva"] = properties["rva"]
					fallthrough
				case "instruction_search", "pe_read":
					filtered["from_result"] = properties["from_result"]
					filtered["result_index"] = properties["result_index"]
				}
				if len(shape.required) > 2 {
					shape.required = []string{"operation", "file_path"}
				}
			}
		}
		for _, name := range shape.fields {
			property, ok := properties[name]
			if !ok {
				return nil, fmt.Errorf("compact schema for %s/%s references unknown field %q", tool, operation, name)
			}
			filtered[name] = property
		}
		if tool == "analyze" && operation != "project" {
			filtered["project"] = map[string]any{"type": "object", "description": "Optional local storage: {storage: local, root: folder}. See analyze/project."}
		}
		if tool == "analyze" && operation == "project" {
			compactProjectFields(filtered)
		}
		if tool == "analyze" && operation == "decompile" {
			for k, desc := range map[string]string{
				"va":               "Up to 16 comma-separated function entries (hex or symbol).",
				"rva":              "Image-relative hex entries instead of va.",
				"from_result":      "Reuse up to 16 functions from a saved result on the same file.",
				"query":            "dataflow: def #ID, uses #ID, value #ID, origin #ID or links.",
				"mnemonic":         "P-code opcode for pcode or dataflow.",
				"offset":           "First matching row per function (zero-based).",
				"count":            "Rows per function for cfg, pcode or dataflow (default 512, max 4096).",
				"pdb_path":         "Matching PE symbols, or none to disable.",
				"annotations_path": "Notes database for C.",
				"line_numbers":     "Include C line numbers and code_hash.",
				"max_output_chars": "Limit output length.",
				"result_offset":    "Continue text by character or saved JSON by row.",
			} {
				if prop, ok := filtered[k].(map[string]any); ok {
					prop["description"] = desc
				}
			}
		}
		if operationProperty, ok := filtered["operation"].(map[string]any); ok {
			copyProperty := make(map[string]any, len(operationProperty)+1)
			for key, value := range operationProperty {
				copyProperty[key] = value
			}
			copyProperty["const"] = operation
			copyProperty["description"] = "Fixed operation: " + operation
			filtered["operation"] = copyProperty
		}
		if len(shape.required) > 0 {
			for _, name := range shape.required {
				if _, ok := filtered[name]; !ok {
					return nil, fmt.Errorf("compact schema for %s/%s requires omitted field %q", tool, operation, name)
				}
			}
			result["required"] = shape.required
		}
		if shape.requiresConnection {
			result["anyOf"] = []any{
				map[string]any{"required": []string{"connection_id"}},
				map[string]any{"required": []string{"connection_profile"}},
				map[string]any{"required": []string{"host", "user"}},
			}
		}
		if shape.requiresCommand {
			result["allOf"] = []any{map[string]any{"oneOf": []any{
				map[string]any{"required": []string{"command"}},
				map[string]any{"required": []string{"powershell_script"}},
			}}}
		}
	} else {
		// Generic compact mode keeps all fields but strips verbose root metadata.
		for name, property := range properties {
			filtered[name] = property
		}
		if required, ok := schema["required"]; ok {
			result["required"] = required
		}
	}
	result["properties"] = filtered
	return json.Marshal(result)
}
