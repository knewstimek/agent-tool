package install

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"agent-tool/tools/agentmsg"
)

// SessionStart arms the first wait. A delivered message ends the wait, and the
// Stop that follows Claude's answer arms the next one.
var messageHookEvents = []string{"SessionStart", "Stop"}

var messageHookArgs = []any{agentmsg.WaitArg, "wait"}

func claudeSettingsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".claude", "settings.json"), nil
}

func isMessageHook(v any) bool {
	hook, _ := v.(map[string]any)
	args, _ := hook["args"].([]any)
	return slices.Equal(args, messageHookArgs)
}

// updateMessageHooks points the agentmsg hooks at exe, or removes them when
// exe is empty. Without add, only hooks that already exist are updated. It
// reports whether the hooks are installed afterwards.
func updateMessageHooks(path, exe string, add bool) (bool, error) {
	config := map[string]any{}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &config)
	} else if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	hooks, ok := config["hooks"].(map[string]any)
	if !ok {
		if config["hooks"] != nil {
			return false, fmt.Errorf("%s: hooks is not an object", path)
		}
		hooks = map[string]any{}
	}

	present := false
	for _, event := range messageHookEvents {
		groups, ok := hooks[event].([]any)
		if !ok && hooks[event] != nil {
			return false, fmt.Errorf("%s: hooks.%s is not an array", path, event)
		}
		var kept []any
		for _, g := range groups {
			group, _ := g.(map[string]any)
			list, _ := group["hooks"].([]any)
			others := slices.DeleteFunc(slices.Clone(list), isMessageHook)
			if len(others) == len(list) {
				kept = append(kept, g)
				continue
			}
			present = true
			if len(others) > 0 {
				group["hooks"] = others
				kept = append(kept, group)
			}
		}
		hooks[event] = kept
	}
	if !present && !add {
		return false, nil
	}
	for _, event := range messageHookEvents {
		groups, _ := hooks[event].([]any)
		if exe != "" {
			groups = append(groups, map[string]any{"hooks": []any{map[string]any{
				"type": "command", "command": filepath.ToSlash(exe), "args": messageHookArgs,
				"asyncRewake": true,
				// Seconds. An idle session must stay reachable, and the
				// default would end the wait after minutes.
				"timeout": 7 * 24 * 3600,
			}}})
		}
		if len(groups) > 0 {
			hooks[event] = groups
		} else {
			delete(hooks, event)
		}
	}
	if len(hooks) > 0 {
		config["hooks"] = hooks
	} else {
		delete(config, "hooks")
	}
	output, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return exe != "", os.WriteFile(path, output, 0o644)
}

// Before this version a hook that woke Claude could loop without end, and a
// version that does not know asyncRewake would block every session on the wait.
var minMessageHookVersion = [3]int{2, 1, 333}

func checkClaudeVersion(output string) error {
	var v [3]int
	if _, err := fmt.Sscanf(output, "%d.%d.%d", &v[0], &v[1], &v[2]); err != nil {
		return fmt.Errorf("cannot read the Claude Code version from %q", output)
	}
	if slices.Compare(v[:], minMessageHookVersion[:]) < 0 {
		m := minMessageHookVersion
		return fmt.Errorf("needs Claude Code %d.%d.%d or later, found %d.%d.%d. Run: claude update", m[0], m[1], m[2], v[0], v[1], v[2])
	}
	return nil
}

func syncClaudeMessageHooks(exe string, add bool) {
	path, err := claudeSettingsPath()
	installed := false
	if err == nil && add {
		var out []byte
		if out, err = exec.Command("claude", "--version").Output(); err == nil {
			err = checkClaudeVersion(string(out))
		}
	}
	if err == nil {
		installed, err = updateMessageHooks(path, exe, add)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Claude Code] Failed to update agentmsg hooks: %v\n", err)
	} else if installed {
		fmt.Println("[Claude Code] agentmsg hooks installed (SessionStart, Stop). New sessions receive messages from other agents.")
	}
}
