package agentmsg

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cliCommand starts an agent CLI. npm installs a .cmd shim on Windows, and
// cmd.exe would reinterpret quotes, % and newlines in the message, so the
// script behind the shim runs under node directly.
func cliCommand(ctx context.Context, name, script string, args ...string) (*exec.Cmd, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("%s is not installed or not on PATH", name)
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext == ".cmd" || ext == ".bat" {
		js := filepath.Join(filepath.Dir(path), "node_modules", filepath.FromSlash(script))
		if _, err := os.Stat(js); err != nil {
			return nil, fmt.Errorf("%s is a batch wrapper that cannot take message text safely. Put %s.exe or its npm install on PATH", path, name)
		}
		node := filepath.Join(filepath.Dir(path), "node.exe")
		if _, err := os.Stat(node); err != nil {
			if node, err = exec.LookPath("node"); err != nil {
				return nil, fmt.Errorf("%s needs node, which is not on PATH", name)
			}
		}
		path, args = node, append([]string{js}, args...)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	hideWindow(cmd)
	return cmd, nil
}

func codexCommand(ctx context.Context, args ...string) (*exec.Cmd, error) {
	return cliCommand(ctx, "codex", "@openai/codex/bin/codex.js", args...)
}

func openCodeCommand(ctx context.Context, args ...string) (*exec.Cmd, error) {
	return cliCommand(ctx, "opencode", "opencode-ai/bin/opencode", args...)
}

func run(cmd *exec.Cmd) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return strings.TrimSpace(out.String()), strings.TrimSpace(errOut.String()), err
}

func sendCodex(ctx context.Context, id, text string) (string, error) {
	cmd, err := codexCommand(ctx, "queue", "--thread", id, "--resume", "--message", text)
	if err != nil {
		return "", err
	}
	out, errOut, err := run(cmd)
	if err != nil {
		return "", fmt.Errorf("codex did not accept the message: %s. Check the address with operation=list app=codex", firstOf(errOut, out, err.Error()))
	}
	if open, known := openCodexSessions(); strings.Contains(errOut+out, "could not resume") && !slices.Contains(open, id) {
		state := "That session is closed, so it is handled when the session is next opened. "
		if !known {
			state = "It is handled now if that session is open in a terminal, otherwise when it is next opened. "
		}
		return "Queued for codex:" + id + ". " + state + "To wake closed sessions too, the user can run: codex app-server daemon start", nil
	}
	return "Sent to codex:" + id + ".", nil
}

func sendOpenCode(ctx context.Context, id, text string) (string, error) {
	body, err := json.Marshal(map[string]string{"text": text, "delivery": "queue"})
	if err != nil {
		return "", err
	}
	cmd, err := openCodeCommand(ctx, "api", "session.prompt", "--param", "sessionID="+id, "--data", string(body))
	if err != nil {
		return "", err
	}
	if out, errOut, err := run(cmd); err != nil {
		return "", fmt.Errorf("opencode did not accept the message: %s. Check the address with operation=list app=opencode", firstOf(out, errOut, err.Error()))
	}
	return "Sent to opencode:" + id + ".", nil
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func listOpenCode(ctx context.Context, limit int) ([]session, error) {
	cmd, err := openCodeCommand(ctx, "api", "session.list", "--param", "limit="+strconv.Itoa(limit),
		"--param", "parentID=null", "--param", "archived=false")
	if err != nil {
		return nil, err
	}
	out, errOut, err := run(cmd)
	if err != nil {
		return nil, errors.New(firstOf(errOut, out, err.Error()))
	}
	var reply struct {
		Data []struct {
			ID       string `json:"id"`
			Title    string `json:"title"`
			Time     struct{ Updated int64 }
			Location struct{ Directory string }
		}
	}
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		return nil, fmt.Errorf("unexpected reply from opencode api: %w", err)
	}
	var sessions []session
	for _, d := range reply.Data {
		sessions = append(sessions, session{id: d.ID, title: d.Title, dir: d.Location.Directory, updated: time.UnixMilli(d.Time.Updated)})
	}
	return sessions, nil
}

// openCodexSessions returns the sessions some Codex process has loaded. Codex
// holds a lock on thread-writer-locks/<id>.lock for as long; a file without a
// lock is left from a crash. known is false when this Codex has no such locks.
func openCodexSessions() (ids []string, known bool) {
	home := os.Getenv("CODEX_HOME")
	if home == "" {
		user, err := os.UserHomeDir()
		if err != nil {
			return nil, false
		}
		home = filepath.Join(user, ".codex")
	}
	dir := filepath.Join(home, "thread-writer-locks")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".lock")
		if ok && validID.MatchString(id) && fileLocked(filepath.Join(dir, e.Name())) {
			ids = append(ids, id)
		}
	}
	return ids, true
}

// listCodex asks for the open sessions by ID, because Codex lists its saved
// history and an open session can be older than the newest closed ones.
func listCodex(ctx context.Context, limit int, closed bool) ([]session, error) {
	open, known := openCodexSessions()
	params := map[string]any{"limit": limit, "sortKey": "updated_at", "useStateDbOnly": true}
	if known && !closed {
		if len(open) == 0 {
			return nil, nil
		}
		params["includedThreadIds"] = open[:min(len(open), 100)]
	}
	request, err := json.Marshal(map[string]any{"id": 2, "method": "thread/list", "params": params})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd, err := codexCommand(ctx, "app-server")
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	// Closing stdin ends the server, including the native process under node
	// that a kill of the direct child would leave behind.
	defer func() {
		stdin.Close()
		_ = cmd.Wait()
	}()

	fmt.Fprintln(stdin, `{"id":1,"method":"initialize","params":{"clientInfo":{"name":"agent-tool","version":"1"}}}`)
	fmt.Fprintln(stdin, `{"method":"initialized"}`)
	fmt.Fprintf(stdin, "%s\n", request)

	lines := bufio.NewReader(stdout)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("codex app-server ended without a session list: %w", err)
		}
		var reply struct {
			ID     int
			Error  *struct{ Message string }
			Result struct {
				Data []struct {
					ID        string `json:"id"`
					Name      string `json:"name"`
					Preview   string `json:"preview"`
					Cwd       string `json:"cwd"`
					UpdatedAt int64  `json:"updatedAt"`
				}
			}
		}
		// Notifications have other shapes, and only the two replies matter.
		if json.Unmarshal(line, &reply) != nil || reply.ID == 0 {
			continue
		}
		if reply.Error != nil {
			return nil, errors.New(reply.Error.Message)
		}
		if reply.ID != 2 {
			continue
		}
		var sessions []session
		for _, d := range reply.Result.Data {
			state := ""
			if known {
				state = "closed"
				if slices.Contains(open, d.ID) {
					state = "open"
				} else if !closed {
					continue // a Codex that does not know includedThreadIds
				}
			}
			sessions = append(sessions, session{id: d.ID, title: firstOf(d.Name, d.Preview), dir: d.Cwd, state: state, updated: time.Unix(d.UpdatedAt, 0)})
		}
		return sessions, nil
	}
}

type claudeSession struct {
	PID       int    `json:"pid"`
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	UpdatedAt int64  `json:"updatedAt"`
}

func claudeSessionsDir() (string, error) {
	base := os.Getenv("CLAUDE_CONFIG_DIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".claude")
	}
	return filepath.Join(base, "sessions"), nil
}

func readClaudeSession(path string) (claudeSession, bool) {
	var s claudeSession
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &s) != nil || !validID.MatchString(s.SessionID) {
		return s, false
	}
	return s, true
}

func runningClaudeSessions() ([]claudeSession, error) {
	dir, err := claudeSessionsDir()
	if err != nil {
		return nil, err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var sessions []claudeSession
	for _, path := range paths {
		if s, ok := readClaudeSession(path); ok && processAlive(s.PID) {
			sessions = append(sessions, s)
		}
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].UpdatedAt > sessions[j].UpdatedAt })
	return sessions, nil
}

// ownClaudeSession prefers the live session file: /clear and /resume change
// the session while this server keeps the environment it started with.
func ownClaudeSession() string {
	if pid, err := strconv.Atoi(os.Getenv("CLAUDE_PID")); err == nil {
		if dir, err := claudeSessionsDir(); err == nil {
			if s, ok := readClaudeSession(filepath.Join(dir, strconv.Itoa(pid)+".json")); ok {
				return s.SessionID
			}
		}
	}
	return os.Getenv("CLAUDE_CODE_SESSION_ID")
}

func listClaude(_ context.Context, limit int) ([]session, error) {
	running, err := runningClaudeSessions()
	if err != nil {
		return nil, err
	}
	var sessions []session
	for _, s := range running[:min(limit, len(running))] {
		state := "inbox only"
		if dir, err := mailboxDir(s.SessionID); err == nil && ring(dir, s.SessionID) {
			state = "listening"
		}
		if s.Status != "" {
			state = s.Status + ", " + state
		}
		sessions = append(sessions, session{id: s.SessionID, title: s.Name, dir: s.Cwd, state: state, updated: time.UnixMilli(s.UpdatedAt)})
	}
	return sessions, nil
}

func sendClaude(id, text string) (string, error) {
	running, err := runningClaudeSessions()
	if err != nil {
		return "", err
	}
	found := false
	for _, s := range running {
		found = found || s.SessionID == id
	}
	if !found {
		return "", fmt.Errorf("no running Claude Code session claude:%s. Use operation=list app=claude to see running sessions", id)
	}
	dir, err := mailboxDir(id)
	if err != nil {
		return "", err
	}
	if err := putMessage(dir, text); err != nil {
		return "", err
	}
	if ring(dir, id) {
		return "Sent to claude:" + id + ".", nil
	}
	return "Stored for claude:" + id + ", which is not listening right now. It arrives when the session's current turn ends if message hooks are installed " +
		"(agent-tool install claude --agentmsg), otherwise when that session calls agentmsg operation=inbox.", nil
}
