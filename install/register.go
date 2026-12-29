package install

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// Registering again changes only which executable is started. Flags such as
// --profile, environment variables and per-tool settings belong to the user.

// serverFlags returns the agent-tool flags of an existing registration. It
// also reads them out of the "cmd /c" wrapper that installTOML writes. Any
// other program's arguments mean nothing to agent-tool and are dropped.
func serverFlags(command string, args []string) []string {
	base := strings.ToLower(path.Base(filepath.ToSlash(command)))
	if strings.HasPrefix(base, "agent-tool") {
		return args
	}
	if (base != "cmd" && base != "cmd.exe") || len(args) < 2 || !strings.EqualFold(args[0], "/c") {
		return nil
	}
	line := strings.TrimSpace(strings.Join(args[1:], " "))
	line = strings.TrimSuffix(line, "2>NUL")
	_, flags, found := strings.Cut(line, "agent-tool")
	if !found {
		return nil
	}
	_, flags, _ = strings.Cut(flags, " ") // rest of the file name
	return strings.Fields(flags)
}

// repointServer sets the executable of a JSON server entry and reports whether
// the entry changed.
func repointServer(entry map[string]any, exe string) bool {
	command, _ := entry["command"].(string)
	list, _ := entry["args"].([]any)
	var args []string
	for _, a := range list {
		s, _ := a.(string)
		args = append(args, s)
	}
	flags := []any{}
	for _, f := range serverFlags(command, args) {
		flags = append(flags, f)
	}
	if command == exe && (len(flags) == len(list) && (len(list) == 0 || reflect.DeepEqual(flags, list))) {
		return false
	}
	entry["command"], entry["args"] = exe, flags
	return true
}

const (
	tomlHeader    = "[mcp_servers.agent-tool]"
	tomlSubHeader = "[mcp_servers.agent-tool."
)

// A section header starts with [ and ends with ] without an = sign, which
// tells it from an array value such as args = ["--flag"].
func isTOMLHeader(line string) bool {
	line = strings.TrimSpace(line)
	return strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.Contains(line, "=")
}

type tomlConfig struct {
	Servers map[string]struct {
		Command string   `toml:"command"`
		Args    []string `toml:"args"`
	} `toml:"mcp_servers"`
}

func codexCommandLines(exe string, flags []string, goos string) []string {
	command, args := exe, flags
	if goos == "windows" {
		// Codex on Windows: wrap with cmd /c to redirect stderr to NUL.
		// Codex's MCP client has a bug (Issue #7155) where the stderr pipe
		// blocks when the server writes to stderr, causing "Transport closed"
		// errors. Redirecting to NUL eliminates the pipe buffer entirely.
		command = "cmd"
		args = []string{"/c", strings.Join(append(append([]string{exe}, flags...), "2>NUL"), " ")}
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = fmt.Sprintf("%q", a)
	}
	return []string{fmt.Sprintf("command = %q", command), "args = [" + strings.Join(quoted, ", ") + "]"}
}

// setTOMLServer registers exe in a Codex config, editing only the command and
// args of an existing section so that comments and other settings stay.
func setTOMLServer(content, exe, goos string) (updated string, existed bool, err error) {
	var config tomlConfig
	if _, err := toml.Decode(content, &config); err != nil {
		return "", false, fmt.Errorf("failed to parse config: %w", err)
	}
	newline := "\n"
	if strings.Contains(content, "\r\n") {
		newline = "\r\n"
		content = strings.ReplaceAll(content, "\r\n", "\n")
	}
	old, registered := config.Servers["agent-tool"]
	lines := strings.Split(content, "\n")
	start := slices.IndexFunc(lines, func(l string) bool { return strings.TrimSpace(l) == tomlHeader })

	if start < 0 {
		// Subsections alone are what older uninstalls left behind.
		if registered && old.Command != "" {
			return "", true, fmt.Errorf("agent-tool is registered without a %s section. Edit its command by hand", tomlHeader)
		}
		section := append([]string{"", tomlHeader}, codexCommandLines(exe, nil, goos)...)
		section = append(section, "enabled = true", "")
		content = strings.TrimLeft(strings.TrimRight(content, "\n")+"\n"+strings.Join(section, "\n"), "\n")
	} else {
		flags := serverFlags(old.Command, old.Args)
		out := append(slices.Clone(lines[:start+1]), codexCommandLines(exe, flags, goos)...)
		i := start + 1
		for ; i < len(lines) && !isTOMLHeader(lines[i]); i++ {
			key, _, found := strings.Cut(lines[i], "=")
			key = strings.TrimSpace(key)
			if !found || (key != "command" && key != "args") {
				out = append(out, lines[i])
				continue
			}
			// The value may span lines: skip until it is complete.
			for value := lines[i]; i+1 < len(lines); value += "\n" + lines[i] {
				var v map[string]any
				if _, err := toml.Decode(value, &v); err == nil {
					break
				}
				i++
			}
		}
		content = strings.Join(append(out, lines[i:]...), "\n")
	}
	if _, err := toml.Decode(content, &config); err != nil {
		return "", registered, fmt.Errorf("editing would break the config, left unchanged: %w", err)
	}
	return strings.ReplaceAll(content, "\n", newline), start >= 0, nil
}

// removeTOMLServer drops the section and its subsections. Subsections left
// alone would define a server without a command.
func removeTOMLServer(content string) (string, bool) {
	var kept []string
	skip, removed := false, false
	for _, line := range strings.Split(content, "\n") {
		if isTOMLHeader(line) {
			header := strings.TrimSpace(line)
			skip = header == tomlHeader || strings.HasPrefix(header, tomlSubHeader)
			removed = removed || skip
		}
		if !skip {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n"), removed
}

// updateClaudeServers points the user and per-project registrations in
// ~/.claude.json at exe. 'claude mcp' cannot edit an entry, and removing and
// adding it would lose its flags and environment. It reports whether a user
// registration exists.
func updateClaudeServers(data []byte, exe string) (updated []byte, registered bool, err error) {
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, false, err
	}
	changed := false
	update := func(holder map[string]any) bool {
		servers, _ := holder["mcpServers"].(map[string]any)
		entry, _ := servers["agent-tool"].(map[string]any)
		if _, local := entry["command"].(string); !local {
			return false
		}
		if repointServer(entry, exe) {
			changed = true
		}
		return true
	}
	registered = update(config)
	projects, _ := config["projects"].(map[string]any)
	for _, p := range projects {
		if project, ok := p.(map[string]any); ok {
			update(project)
		}
	}
	if !changed {
		return nil, registered, nil
	}
	updated, err = json.MarshalIndent(config, "", "  ")
	return updated, registered, err
}

func setCodexServer(content, exe string) (string, bool, error) {
	return setTOMLServer(content, exe, runtime.GOOS)
}
