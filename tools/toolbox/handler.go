package toolbox

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"agent-tool/common"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxRawOutputChunkChars = common.HardOutputChars - 1024

type Spec struct {
	Name     string
	Group    string
	Hint     string
	Register func()
}

type Manager struct {
	mu      sync.Mutex
	server  *mcp.Server
	specs   map[string]Spec
	active  map[string]bool
	version string
}

type Input struct {
	Operation      string         `json:"operation,omitempty" jsonschema:"list (default), describe, call, output, job, enable, disable, or profile"`
	Tools          []string       `json:"tools,omitempty" jsonschema:"Tool names for enable/disable"`
	Groups         []string       `json:"groups,omitempty" jsonschema:"Groups for enable/disable: core, file, coding, system, remote, data, analysis, windows"`
	Profile        string         `json:"profile,omitempty" jsonschema:"Profile to add: core-lite, core, coding, remote, analysis, or full; append +tool names for extra tools"`
	Tool           string         `json:"tool,omitempty" jsonschema:"Target tool for describe/call"`
	Arguments      map[string]any `json:"arguments,omitempty" jsonschema:"Target arguments for call; describe first if unknown"`
	OutputID       string         `json:"output_id,omitempty" jsonschema:"Raw output ID for output"`
	OutputOffset   int            `json:"output_offset,omitempty" jsonschema:"Output character offset; default 0"`
	OutputMaxChars int            `json:"output_max_chars,omitempty" jsonschema:"Output character limit; default 32768, max 130048"`
	JobAction      string         `json:"job_action,omitempty" jsonschema:"For job: status (default), wait, tail, cancel, list"`
	JobID          string         `json:"job_id,omitempty" jsonschema:"For job: id from a yielded call"`
	WaitSec        int            `json:"wait_sec,omitempty" jsonschema:"For job wait: seconds (default 30, max 300)"`
	TailLines      int            `json:"tail_lines,omitempty" jsonschema:"For job: tail lines (default 20); set on wait/status to get only the tail of a finished job"`
	Compact        bool           `json:"compact,omitempty" jsonschema:"Return a reduced describe schema"`
	ToolOperation  string         `json:"tool_operation,omitempty" jsonschema:"Operation-specific compact schema, e.g. execute"`
	SchemaHandle   string         `json:"schema_handle,omitempty" jsonschema:"Prior handle; short acknowledgement if unchanged"`
}

// UnmarshalJSON preserves nested integer arguments when the gateway itself is
// decoded by SafeAddTool, before it forwards them to the target's validation.
func (input *Input) UnmarshalJSON(data []byte) error {
	type plain Input
	envelope := struct {
		*plain
		Arguments json.RawMessage `json:"arguments"`
	}{plain: (*plain)(input)}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return err
	}
	if len(envelope.Arguments) > 0 {
		var err error
		input.Arguments, err = common.DecodeToolArguments(envelope.Arguments)
		return err
	}
	return nil
}

type Output struct {
	Result       string   `json:"result"`
	Active       []string `json:"active"`
	Changed      []string `json:"changed,omitempty"`
	SchemaHandle string   `json:"schema_handle,omitempty"`
}

func NewManager(server *mcp.Server, specs []Spec, version ...string) *Manager {
	m := &Manager{server: server, specs: make(map[string]Spec), active: make(map[string]bool)}
	if len(version) > 0 {
		m.version = strings.TrimSpace(version[0])
	}
	for _, spec := range specs {
		m.specs[spec.Name] = spec
	}
	return m
}

func (m *Manager) EnableProfile(profile string) error {
	names, groups, ok := profileSelection(strings.ToLower(strings.TrimSpace(profile)))
	if !ok {
		return fmt.Errorf("unknown profile %q (use core-lite, core, coding, remote, analysis, or full; optionally append +tool names)", profile)
	}
	_, err := m.change(true, names, groups)
	return err
}

func (m *Manager) RegisterTool() {
	common.SafeAddTool(m.server, &mcp.Tool{
		Name:        "toolbox",
		Description: `Discover and call tools without loading every schema. Use describe, preferably compact with tool_operation, then call with arguments. Reuse schema_handle. output retrieves preserved paged command output. job collects results of calls that returned a job_id, limited to the originating MCP session. list shows tools; enable/disable/profile manage direct bindings. Profiles: core-lite, core, coding, remote, analysis, full.`,
	}, m.Handle)
}

func (m *Manager) Handle(ctx context.Context, req *mcp.CallToolRequest, input Input) (*mcp.CallToolResult, Output, error) {
	op := strings.ToLower(strings.TrimSpace(input.Operation))
	if op == "" {
		op = "list"
	}
	var changed []string
	var err error
	switch op {
	case "list":
	case "describe":
		return m.describe(input.Tool, input.Compact, input.ToolOperation, input.SchemaHandle)
	case "call":
		return m.call(ctx, req, input.Tool, input.Arguments)
	case "output":
		return m.output(input.OutputID, input.OutputOffset, input.OutputMaxChars)
	case "job":
		res := common.HandleJobOperation(ctx, input.JobAction, input.JobID, input.WaitSec, common.JobRenderOptions{TailLines: input.TailLines, TailOnly: input.TailLines > 0})
		return res, Output{}, nil
	case "enable":
		changed, err = m.change(true, input.Tools, input.Groups)
	case "disable":
		changed, err = m.change(false, input.Tools, input.Groups)
	case "profile":
		names, groups, ok := profileSelection(strings.ToLower(strings.TrimSpace(input.Profile)))
		if !ok {
			err = fmt.Errorf("unknown profile %q (use core-lite, core, coding, remote, analysis, or full; optionally append +tool names)", input.Profile)
			break
		}
		changed, err = m.change(true, names, groups)
	default:
		err = fmt.Errorf("operation must be list, describe, call, output, job, enable, disable, or profile")
	}
	if err != nil {
		msg := err.Error()
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}, IsError: true}, Output{Result: msg}, nil
	}
	active, available := m.inventory()
	var sb strings.Builder
	sb.WriteString("Active tools: " + strings.Join(active, ", ") + "\n")
	if len(changed) > 0 {
		sb.WriteString("Changed: " + strings.Join(changed, ", ") + "\n")
	}
	sb.WriteString("Available by group:\n")
	groups := make([]string, 0, len(available))
	for group := range available {
		groups = append(groups, group)
	}
	sort.Strings(groups)
	for _, group := range groups {
		labels := append([]string(nil), available[group]...)
		for i, name := range labels {
			if hint := strings.TrimSpace(m.specs[name].Hint); hint != "" {
				labels[i] = name + " (" + hint + ")"
			}
		}
		sb.WriteString(fmt.Sprintf("- %s: %s\n", group, strings.Join(labels, ", ")))
	}
	sb.WriteString("Gateway: use operation=describe with tool=<name>, then operation=call with arguments={...}. This works even if newly enabled direct tools do not appear in the client.\n")
	result := sb.String()
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, Output{Result: result, Active: active, Changed: changed}, nil
}

func (m *Manager) output(id string, offset, maxChars int) (*mcp.CallToolResult, Output, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return gatewayError("output_id is required for operation=output")
	}
	if offset < 0 {
		return gatewayError("output_offset must be non-negative")
	}
	if maxChars == 0 {
		maxChars = common.DefaultOutputChars
	}
	if maxChars < 1 || maxChars > maxRawOutputChunkChars {
		return gatewayError(fmt.Sprintf("output_max_chars must be between 1 and %d", maxRawOutputChunkChars))
	}
	record, ok := common.LoadRawOutput(id)
	if !ok {
		return gatewayError("raw output not found or expired")
	}
	runes := []rune(record.Content)
	if offset > len(runes) {
		return gatewayError(fmt.Sprintf("output_offset %d exceeds output length %d", offset, len(runes)))
	}
	end := offset + maxChars
	if end > len(runes) {
		end = len(runes)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Raw command output\noutput_id: %s\nsource: %s\n", record.ID, record.Source))
	sb.WriteString(fmt.Sprintf("created_at: %s\nexpires_at: %s\n", record.CreatedAt.UTC().Format(time.RFC3339), record.ExpiresAt.UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("original_bytes: %d\ntruncated: %t\nrange: %d:%d of %d characters\n", record.OriginalBytes, record.Truncated, offset, end, len(runes)))
	if end < len(runes) {
		sb.WriteString(fmt.Sprintf("next_offset: %d\n", end))
	}
	sb.WriteString("\n")
	sb.WriteString(string(runes[offset:end]))
	result := sb.String()
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, Output{Result: result}, nil
}

func (m *Manager) describe(name string, compact bool, toolOperation, knownHandle string) (*mcp.CallToolResult, Output, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return gatewayError("tool is required for operation=describe")
	}
	changed, err := m.change(true, []string{name}, nil)
	if err != nil {
		return gatewayError(err.Error())
	}
	registration, ok := common.RegisteredSafeTool(m.server, name)
	if !ok {
		return gatewayError(fmt.Sprintf("tool %q registered without a SafeAddTool gateway handler", name))
	}
	schema, err := json.Marshal(registration.Tool.InputSchema)
	if err != nil {
		return gatewayError(fmt.Sprintf("cannot encode schema for %q: %v", name, err))
	}
	toolOperation = strings.ToLower(strings.TrimSpace(toolOperation))
	if compact {
		schema, err = compactInputSchema(schema, name, toolOperation)
		if err != nil {
			return gatewayError(err.Error())
		}
	}
	digest := sha256.Sum256(append([]byte(name+"\x00"+m.version+"\x00"+toolOperation+"\x00"), schema...))
	handle := fmt.Sprintf("schema_%s_%x", name, digest[:8])
	if strings.TrimSpace(knownHandle) == handle {
		result := fmt.Sprintf("Schema unchanged: %s. Call through toolbox with operation=call, tool=%s, arguments={...}\n", handle, name)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, Output{Result: result, Changed: changed, SchemaHandle: handle}, nil
	}
	spec := m.specs[name]
	var result string
	if compact {
		result = fmt.Sprintf("Tool: %s\nOperation: %s\nSchema handle: %s\nInput schema (JSON):\n%s\nCall: operation=call, tool=%s, arguments={...}\n",
			name, toolOperation, handle, schema, name)
	} else {
		result = fmt.Sprintf("Tool: %s\nGroup: %s\nDescription:\n%s\nSchema handle: %s\nInput schema (JSON):\n%s\nCall through toolbox: operation=call, tool=%s, arguments={...}\n",
			name, spec.Group, registration.Tool.Description, handle, schema, name)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, Output{
		Result: result, Changed: changed, SchemaHandle: handle,
	}, nil
}

func (m *Manager) call(ctx context.Context, req *mcp.CallToolRequest, name string, arguments map[string]any) (*mcp.CallToolResult, Output, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return gatewayError("tool is required for operation=call")
	}
	if req == nil || req.Params == nil {
		return gatewayError("toolbox call requires an MCP tool request context")
	}
	if _, err := m.change(true, []string{name}, nil); err != nil {
		return gatewayError(err.Error())
	}
	registration, ok := common.RegisteredSafeTool(m.server, name)
	if !ok {
		return gatewayError(fmt.Sprintf("tool %q registered without a SafeAddTool gateway handler", name))
	}
	if arguments == nil {
		arguments = make(map[string]any)
	}
	rawArguments, err := json.Marshal(arguments)
	if err != nil {
		return gatewayError(fmt.Sprintf("cannot encode arguments for %q: %v", name, err))
	}
	forwarded := *req
	params := *req.Params
	params.Name = name
	params.Arguments = rawArguments
	forwarded.Params = &params
	result, err := registration.Handler(ctx, &forwarded)
	if err != nil {
		return gatewayError(fmt.Sprintf("%s gateway call failed: %v", name, err))
	}
	return result, Output{Result: fmt.Sprintf("called %s through toolbox", name)}, nil
}

func gatewayError(message string) (*mcp.CallToolResult, Output, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: message}},
		IsError: true,
	}, Output{Result: message}, nil
}

func (m *Manager) change(enable bool, names, groups []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	selected := make(map[string]bool)
	for _, name := range names {
		name = strings.TrimSpace(name)
		if _, ok := m.specs[name]; !ok {
			return nil, fmt.Errorf("unknown tool %q", name)
		}
		selected[name] = true
	}
	for _, group := range groups {
		group = strings.ToLower(strings.TrimSpace(group))
		found := false
		for name, spec := range m.specs {
			if spec.Group == group {
				selected[name] = true
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown or empty tool group %q", group)
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("provide at least one tool or group")
	}
	ordered := make([]string, 0, len(selected))
	for name := range selected {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	changed := make([]string, 0, len(ordered))
	for _, name := range ordered {
		if enable && !m.active[name] {
			m.specs[name].Register()
			m.active[name] = true
			changed = append(changed, "+"+name)
		} else if !enable && m.active[name] {
			m.server.RemoveTools(name)
			delete(m.active, name)
			changed = append(changed, "-"+name)
		}
	}
	return changed, nil
}

func (m *Manager) inventory() ([]string, map[string][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := make([]string, 0, len(m.active)+1)
	active = append(active, "toolbox")
	available := make(map[string][]string)
	for name, spec := range m.specs {
		if m.active[name] {
			active = append(active, name)
		}
		available[spec.Group] = append(available[spec.Group], name)
	}
	sort.Strings(active)
	for group := range available {
		sort.Strings(available[group])
	}
	return active, available
}

func profileGroups(profile string) ([]string, bool) {
	switch profile {
	case "core", "":
		return []string{"core"}, true
	case "coding":
		return []string{"core", "file", "coding"}, true
	case "remote":
		return []string{"core", "remote"}, true
	case "analysis":
		return []string{"core", "analysis"}, true
	case "full":
		return []string{"core", "file", "coding", "system", "remote", "data", "analysis", "windows"}, true
	default:
		return nil, false
	}
}

func profileSelection(profile string) ([]string, []string, bool) {
	parts := strings.Split(profile, "+")
	base := strings.TrimSpace(parts[0])
	if len(parts) > 1 && base == "" {
		return nil, nil, false
	}
	var names, groups []string
	if base == "core-lite" {
		names = []string{"calc", "edit", "grep", "read", "write"}
	} else {
		var ok bool
		groups, ok = profileGroups(base)
		if !ok {
			return nil, nil, false
		}
	}
	for _, extra := range parts[1:] {
		extra = strings.TrimSpace(extra)
		if extra == "" {
			return nil, nil, false
		}
		names = append(names, extra)
	}
	// change validates every explicit name before registering any selected tool.
	return names, groups, true
}
