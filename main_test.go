package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"agent-tool/internal/vault"
	"agent-tool/tools/ssh"
	"agent-tool/tools/toolbox"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tool descriptions, parameter descriptions and help cost tokens on every
// session or call, so they hold only what changes the agent's next call. How
// the tool is built is not written there (nor moved to the README). These
// tests hold that line: a size budget and a few giveaway phrases.

const (
	toolDescriptionMax  = 1500
	paramDescriptionMax = 600
)

var implementationProse = []string{
	"powered by", "pure go", "no cgo", "zero token", "wazero", "tree-sitter",
	"under the hood", "blazing",
}

func proseHits(text string) []string {
	lower := strings.ToLower(text)
	var hits []string
	for _, phrase := range implementationProse {
		if strings.Contains(lower, phrase) {
			hits = append(hits, phrase)
		}
	}
	return hits
}

func fullSession(t *testing.T) *mcp.ClientSession {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "agent-tool", Version: "test"}, nil)
	for _, spec := range toolSpecs(server) {
		spec.Register()
	}
	return connectTestServer(t, server)
}

func connectTestServer(t *testing.T, server *mcp.Server) *mcp.ClientSession {
	t.Helper()
	a, b := mcp.NewInMemoryTransports()
	session, err := server.Connect(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil).Connect(t.Context(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close(); _ = session.Close(); _ = session.Wait() })
	return peer
}

func TestAnalysisSkillCalls(t *testing.T) {
	root := t.TempDir()
	for _, key := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME"} {
		t.Setenv(key, root)
	}
	doc, err := os.ReadFile("skills/agent-tool-reversing/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs("tools/analyze/testdata/pdb/fixture_x64.exe")
	if err != nil {
		t.Fatal(err)
	}
	peer := fullSession(t)
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(doc), "\n") {
		if !strings.HasPrefix(line, "    {\"operation\"") {
			continue
		}
		var args map[string]any
		if err := json.Unmarshal([]byte(line), &args); err != nil {
			t.Fatal(err)
		}
		if args["operation"] == "project" {
			created, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: map[string]any{"operation": "project", "project": map[string]any{"name": "demo", "action": "create"}}})
			if err != nil || created.IsError {
				t.Fatal(err, created)
			}
		} else {
			args["file_path"] = path
		}
		res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %v", args["operation"], err, res)
		}
		if args["operation"] == "project" {
			var summary map[string]any
			if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &summary); err != nil || summary["name"] != "demo" || summary["files"] != float64(0) {
				t.Fatal(err, summary)
			}
			seen["project"] = true
			continue
		}
		var page struct {
			Total int
			Rows  []map[string]any
		}
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &page); err != nil || page.Total == 0 || len(page.Rows) == 0 {
			t.Fatalf("%s: no JSON rows (%v)", args["operation"], err)
		}
		op := args["operation"].(string)
		seen[op] = true
		if op == "strings" && args["encoding"] != nil {
			if page.Rows[0]["candidates"] == nil {
				t.Fatal("missing encoding candidates")
			}
			seen["multilingual"] = true
		}
		if opts, ok := args["result_options"].(map[string]any); ok && opts["derive"] != nil {
			if page.Rows[0]["median:kib"] == nil || page.Rows[0]["p95:kib"] == nil {
				t.Fatal("missing section statistics")
			}
			seen["statistics"] = true
		}
	}
	for _, op := range []string{"identify", "pe_info", "pe_read", "pattern_search", "strings", "multilingual", "statistics", "result_store", "project"} {
		if !seen[op] {
			t.Errorf("no skill example for %s", op)
		}
	}
}
func TestAnalysisWorkflowMCP(t *testing.T) {
	root := t.TempDir()
	for _, k := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME"} {
		t.Setenv(k, root)
	}
	path, err := filepath.Abs("tools/analyze/testdata/pdb/fixture_x64.exe")
	if err != nil {
		t.Fatal(err)
	}
	peer := fullSession(t)
	call := func(op string, args map[string]any) map[string]any {
		t.Helper()
		args["operation"] = op
		args["file_path"] = path
		res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %v", op, err, res)
		}
		var data map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	info := call("identify", map[string]any{})
	if info["rows"].([]any)[0].(map[string]any)["format"] != "PE" {
		t.Fatal(info)
	}
	src := call("strings", map[string]any{"encoding": "cp949,utf8", "min_length": 2, "search_options": map[string]any{"length": 2, "unique": true}})
	if src["total"] != float64(1) {
		t.Fatal(src)
	}
	id := src["result_id"]
	call("result_store", map[string]any{"result_id": id, "store": map[string]any{"action": "save", "name": "MZ"}})
	peer = fullSession(t)
	restored := call("result_store", map[string]any{"store": map[string]any{"action": "load", "name": "MZ"}})
	next := restored["result_id"]
	if id == next {
		t.Fatal("expected a new session ID")
	}
	page := call("strings", map[string]any{"result_id": next, "result_options": map[string]any{
		"join": "inner", "keys": []string{"offset"}, "other": next,
		"derive":    []any{map[string]any{"name": "n", "op": "add", "args": []string{"left.chars", "right.chars"}}},
		"aggregate": []string{"avg:n"}}})
	if page["rows"].([]any)[0].(map[string]any)["avg:n"] != "4" {
		t.Fatal(page)
	}
}
func TestAnalyzeResultReuseMCP(t *testing.T) {
	path, err := filepath.Abs("tools/analyze/testdata/pdb/fixture_x64.exe")
	if err != nil {
		t.Fatal(err)
	}
	peer := fullSession(t)
	call := func(client *mcp.ClientSession, args map[string]any, fail bool) map[string]any {
		t.Helper()
		args["file_path"] = path
		res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: args})
		if err != nil || res.IsError != fail {
			t.Fatalf("call %s: %v %v", args["operation"], err, res)
		}
		if fail {
			return nil
		}
		var page map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	tables := call(peer, map[string]any{"operation": "pe_info", "pe_options": []string{"directories"}, "max_results": 1}, false)
	if tables["total"] != float64(16) {
		t.Fatal(tables)
	}
	grouped := call(peer, map[string]any{"operation": "pe_info", "result_id": tables["result_id"], "result_options": map[string]any{"filter": []any{map[string]any{"field": "size", "op": "ge", "value": "0"}}, "aggregate": []string{"count"}}}, false)
	if grouped["rows"].([]any)[0].(map[string]any)["count"] != float64(16) {
		t.Fatal(grouped)
	}
	hits := call(peer, map[string]any{"operation": "pattern_search", "pattern": "M(Z)", "search_options": map[string]any{"regex": true, "offset": 0, "length": 2}, "result_options": map[string]any{"summary": true}}, false)
	if hits["total"] != float64(1) || len(hits["rows"].([]any)) != 0 {
		t.Fatal(hits)
	}
	raw := call(peer, map[string]any{"operation": "pe_read", "from_result": hits["result_id"], "reads": []any{map[string]any{"types": "u16"}}, "result_options": map[string]any{"source_rows": []string{"0"}}}, false)
	if raw["rows"].([]any)[0].(map[string]any)["values"].([]any)[0] != float64(0x5a4d) {
		t.Fatal(raw)
	}
	batch := call(peer, map[string]any{"operation": "pe_read", "output_format": "json",
		"reads": []map[string]any{{"rva": "0", "types": "u16"}, {"offset": 0, "fields": []map[string]any{{"name": "signature", "type": "bytes", "length": 2}}}}}, false)
	if batch["total"] != float64(2) || batch["rows"].([]any)[0].(map[string]any)["values"].([]any)[0] != float64(0x5a4d) {
		t.Fatalf("PE header reads: %v", batch)
	}
	if batch["rows"].([]any)[1].(map[string]any)["values"].(map[string]any)["signature"] != "4d5a" {
		t.Fatal("expected raw MZ bytes")
	}
	src := call(peer, map[string]any{"operation": "instruction_search", "function_summary": map[string]any{}, "output_format": "json", "max_results": 1, "mnemonic": "ret"}, false)
	replay := map[string]any{"operation": "instruction_search", "result_id": src["result_id"], "result_offset": src["next_offset"]}
	next := call(peer, replay, false)
	if next["offset"] != float64(1) || next["result_id"] != src["result_id"] {
		t.Fatal("missing second page")
	}
	call(fullSession(t), replay, true)
	linked := call(peer, map[string]any{"operation": "disassemble", "from_result": src["result_id"], "output_format": "json", "address_format": "rva", "count": 1}, false)
	row := linked["rows"].([]any)[0].(map[string]any)
	if row["rva"] == nil || row["va"] != nil || row["mnemonic"] == nil {
		t.Errorf("address format: %v", row)
	}
}

func TestFunctionSummaryMCP(t *testing.T) {
	path, err := filepath.Abs("tools/analyze/testdata/pdb/fixture_x64.exe")
	if err != nil {
		t.Fatal(err)
	}
	result, err := fullSession(t).CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: map[string]any{
		"operation": "instruction_search", "file_path": path, "mnemonic": "RET", "max_results": 1,
		"function_summary": map[string]any{"show": "ret", "limit": 1},
	}})
	if err != nil || result.IsError {
		t.Fatalf("instruction_search function_summary: %v %v", result, err)
	}
	text := result.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{"rva=", ": ret", "Shown 1 of", "result_offset=1"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q: %.500s", want, text)
		}
	}
}

func TestDisassembleRangesMCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, []byte{0x90, 0xe8, 0, 0, 0, 0, 0xcc}, 0600); err != nil {
		t.Fatal(err)
	}
	peer := fullSession(t)
	result, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "analyze", Arguments: map[string]any{
		"operation": "disassemble", "file_path": path, "ranges": []map[string]any{
			{"offset": 0, "length": 7, "include": "^call ", "before": 1},
			{"offset": 6, "length": 1, "exclude": "int3"},
		},
	}})
	if err != nil || result.IsError {
		t.Fatalf("disassemble ranges: %v %v", result, err)
	}
	text := result.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(text, "0x0:  nop\n0x1:  call") || strings.Contains(text, "int3") || !strings.Contains(text, "0 rows") {
		t.Fatalf("unexpected range output: %s", text)
	}
}

func TestProfileSearchThroughCoreLiteToolbox(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "connections.json")
	t.Setenv("AGENT_TOOL_CONNECTION_PROFILE_FILE", path)
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "profiles.sqlite"))
	data := `{"profiles":{
		" uncallable":{"host":"example.invalid"},
		"legacy":{"host":"example.invalid","user":"example","tags":false},
		"Archive":{"host":"example.invalid","user":"example","description":"Daily 백업","aliases":["copy"],"tags":["prod"],"password":"private-pass","key_file":"private-file","jump_passphrase":"private-jump"},
		"copy":{"tags":["prod"]},
		"other":{"aliases":["copy"],"tags":["prod"]}
	}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "agent-tool", Version: "test"}, nil)
	manager := toolbox.NewManager(server, toolSpecs(server), Version)
	if err := manager.EnableProfile("core-lite"); err != nil {
		t.Fatal(err)
	}
	manager.RegisterTool()
	peer := connectTestServer(t, server)

	call := func(operation string, arguments map[string]any) *mcp.CallToolResult {
		t.Helper()
		params := map[string]any{"operation": operation, "tool": "profile_search"}
		if arguments != nil {
			params["arguments"] = arguments
		}
		result, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "toolbox", Arguments: params})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	describe := call("describe", nil)
	if describe.IsError || !strings.Contains(describe.Content[0].(*mcp.TextContent).Text, `"query"`) {
		t.Fatalf("profile search schema unavailable: %+v", describe)
	}
	for _, kind := range vault.Kinds() {
		if !regexp.MustCompile(`[ ,]` + kind + `[ ,.]`).MatchString(describe.Content[0].(*mcp.TextContent).Text) {
			t.Errorf("profile_search does not name the kind %s", kind)
		}
	}
	if result := call("call", map[string]any{"kind": "oracle-cloud"}); !result.IsError || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, ", oci,") {
		t.Errorf("unknown kind does not list the kinds: %+v", result.Content)
	}
	check := func(args map[string]any, names string, total, next int) {
		t.Helper()
		result := call("call", args)
		raw, err := json.Marshal(result)
		if err != nil || result.IsError || strings.Contains(string(raw), "private-") {
			t.Fatalf("unexpected profile search result: %s (%v)", raw, err)
		}
		raw = []byte(result.Content[0].(*mcp.TextContent).Text)
		var output struct {
			Profiles []struct {
				Name string `json:"connection_profile"`
			} `json:"profiles"`
			Total int `json:"total"`
			Next  int `json:"next_offset"`
		}
		if err := json.Unmarshal(raw, &output); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, profile := range output.Profiles {
			got = append(got, profile.Name)
		}
		if output.Profiles == nil || strings.Join(got, ",") != names || output.Total != total || output.Next != next {
			t.Fatalf("unexpected profile page: %s", raw)
		}
	}
	check(map[string]any{"query": "COPY", "limit": 1}, "copy", 3, 1)
	check(map[string]any{"query": "copy", "offset": 1}, "Archive,other", 3, 0)
	check(map[string]any{"query": "백업 PROD"}, "Archive", 1, 0)
	connection := ssh.SSHInput{ConnectionProfile: "Archive"}
	if _, err := ssh.ResolveConnection(&connection); err != nil || connection.Host != "example.invalid" {
		t.Fatalf("search result did not resolve to the configured connection: %v", err)
	}
	check(nil, "Archive,copy,legacy,other", 4, 0)
	check(map[string]any{"query": "private"}, "", 0, 0)
	check(map[string]any{"kind": "mysql"}, "", 0, 0)
	check(map[string]any{"kind": "sftp", "query": "백업"}, "Archive", 1, 0)
	if result := call("call", map[string]any{"offset": -1}); !result.IsError {
		t.Fatal("negative offset succeeded")
	}
	long := strings.Repeat("x", 20*1024)
	data = `{"connections":{"first":{"description":"` + long + `"},"second":{"description":"` + long + `"}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	check(nil, "first", 2, 1)
	check(map[string]any{"offset": 1}, "second", 2, 0)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	result := call("call", nil)
	if !result.IsError || strings.Contains(result.Content[0].(*mcp.TextContent).Text, path) {
		t.Fatal("missing configured file must give a path-free tool error")
	}
	fixture := filepath.Join(dir, "api.json")
	if err := os.WriteFile(fixture, []byte(`{"endpoint":"https://example.invalid","token":"private-fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.RunCLI(t.Context(), []string{"put", "api", "reports", "--input", fixture}); err != nil {
		t.Fatal(err)
	}
	check(map[string]any{"kind": "api"}, "reports", 1, 0)
	check(map[string]any{"kind": "api", "query": "private"}, "", 0, 0)
}

func TestToolDescriptionsStayActionable(t *testing.T) {
	tools, err := fullSession(t).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) < 30 {
		t.Fatalf("only %d tools registered", len(tools.Tools))
	}
	for _, tool := range tools.Tools {
		if n := len(tool.Description); n > toolDescriptionMax {
			t.Errorf("%s: description is %d chars (max %d); move usage detail to agent_tool_help and delete the rest", tool.Name, n, toolDescriptionMax)
		}
		if hits := proseHits(tool.Description); len(hits) > 0 {
			t.Errorf("%s: description has implementation prose %q; say what the agent can do with the tool instead", tool.Name, hits)
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s: input schema: %v", tool.Name, err)
		}
		for name, p := range schema.Properties {
			if n := len(p.Description); n > paramDescriptionMax {
				t.Errorf("%s.%s: description is %d chars (max %d)", tool.Name, name, n, paramDescriptionMax)
			}
			if hits := proseHits(p.Description); len(hits) > 0 {
				t.Errorf("%s.%s: description has implementation prose %q", tool.Name, name, hits)
			}
		}
	}
}

// helpText reads one help answer through the tool, as an agent does.
func helpText(t *testing.T, peer *mcp.ClientSession, topic string) string {
	t.Helper()
	res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "agent_tool_help", Arguments: map[string]any{"topic": topic}})
	if err != nil {
		t.Fatalf("agent_tool_help %q: %v", topic, err)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

// listAfter returns the comma-separated names that follow marker in text.
func listAfter(text, marker string) []string {
	_, rest, ok := strings.Cut(text, marker)
	if !ok {
		return nil
	}
	rest, _, _ = strings.Cut(rest, "\n")
	var names []string
	for _, name := range strings.Split(rest, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func TestHelpStaysActionable(t *testing.T) {
	peer := fullSession(t)
	topics := listAfter(helpText(t, peer, "no-such-topic"), "Available topics: ")
	if len(topics) < 8 {
		t.Fatalf("could not list help topics: %v", topics)
	}
	for _, topic := range topics {
		text := helpText(t, peer, topic)
		// An indexed topic answers with its index; its sections are read in
		// full by asking for all of them.
		if sections := listAfter(helpText(t, peer, topic+"/no-such-section"), "Available: "); len(sections) > 0 {
			text += "\n" + helpText(t, peer, topic+"/"+strings.Join(sections, ","))
		}
		if hits := proseHits(text); len(hits) > 0 {
			t.Errorf("help topic %s has implementation prose %q; keep what changes the agent's next call and delete the rest", topic, hits)
		}
		for i := 0; i < len(text); i++ {
			if text[i] > 127 {
				t.Errorf("help topic %s has non-ASCII text near %q", topic, text[max(0, i-20):min(len(text), i+20)])
				break
			}
		}
	}
}
