package agentmsg

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A Claude Code session has no command that delivers a message from outside,
// but an asyncRewake hook that exits with code 2 wakes it, idle or not. The
// hook runs "agent-tool agentmsg wait", which blocks until a message is in the
// session's mailbox directory. The sender stores the message first and then
// connects to the waiter's port (the bell file), so nothing is polled and a
// message sent while nobody waits is found by the next waiter.

// WaitArg is the subcommand the Claude Code hooks run.
const WaitArg = "agentmsg"

const (
	messageExt = ".msg"
	bellFile   = "bell"
	staleAfter = 30 * 24 * time.Hour
)

// dataDir is under the home directory, not AppData: packaged desktop apps get
// a private copy of AppData, and the two sides would use different mailboxes.
func dataDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot find the home directory: %w", err)
	}
	return filepath.Join(home, ".agent-tool", "agentmsg"), nil
}

func mailboxDir(id string) (string, error) {
	if !validID.MatchString(id) {
		return "", fmt.Errorf("invalid session ID %q", id)
	}
	root, err := dataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "claude", id), nil
}

func putMessage(dir, text string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	name := filepath.Join(dir, fmt.Sprintf("%020d-%s", time.Now().UnixNano(), hex.EncodeToString(suffix[:])))
	if err := os.WriteFile(name+".tmp", []byte(text), 0o600); err != nil {
		return err
	}
	return os.Rename(name+".tmp", name+messageExt)
}

// takeMessages removes and returns the oldest messages up to maxChars, always
// at least one. Removing the file is the claim: when the waiter and an inbox
// call race for a message, only the one whose removal succeeds returns it.
func takeMessages(dir string, maxChars int) (messages []string, more bool, err error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*"+messageExt))
	if err != nil {
		return nil, false, err
	}
	sort.Strings(paths)
	used := 0
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		n := utf8.RuneCount(data)
		if len(messages) > 0 && used+n > maxChars {
			return messages, true, nil
		}
		if os.Remove(path) != nil {
			continue
		}
		messages = append(messages, string(data))
		used += n
	}
	return messages, false, nil
}

// ring wakes the session's waiter and reports whether one answered. The waiter
// answers with its session ID, which tells it apart from an unrelated program
// that was given the port of a waiter that died.
func ring(dir, id string) bool {
	port, err := os.ReadFile(filepath.Join(dir, bellFile))
	if err != nil {
		return false
	}
	if _, err := strconv.ParseUint(string(port), 10, 16); err != nil {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", string(port)), time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	answer, _ := io.ReadAll(io.LimitReader(conn, 256))
	return string(answer) == id
}

// RunWait is the hook command. It returns the process exit code: 2 with the
// message on stderr wakes Claude, 0 does nothing.
func RunWait(args []string, stdin io.Reader, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "wait" {
		fmt.Fprintln(stderr, "usage: agent-tool agentmsg wait (run by the Claude Code hooks that 'agent-tool install claude --agentmsg' adds)")
		return 1
	}
	// claude -p and SDK runs exit only after their hooks do, so a waiter there
	// would hang them.
	if strings.HasPrefix(os.Getenv("CLAUDE_CODE_ENTRYPOINT"), "sdk") || os.Getenv("CLAUDE_CODE_SESSION_ATTENDED") == "0" {
		return 0
	}
	var hook struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(stdin).Decode(&hook); err != nil {
		fmt.Fprintln(stderr, "agentmsg wait: expected Claude Code hook JSON on stdin")
		return 1
	}
	dir, err := mailboxDir(hook.SessionID)
	if err != nil {
		fmt.Fprintln(stderr, "agentmsg wait:", err)
		return 1
	}
	if ring(dir, hook.SessionID) {
		return 0 // SessionStart and every Stop start a waiter; one is enough.
	}
	removeStale(filepath.Dir(dir))
	text, err := waitForMessage(dir, hook.SessionID)
	if err != nil {
		fmt.Fprintln(stderr, "agentmsg wait:", err)
		return 1
	}
	// Claude Code shows the user only that a hook ran, not what it said.
	fmt.Fprintf(stderr, "%s\n\n(The user cannot see this message. Say who sent it and what it says.)\n", text)
	return 2
}

func waitForMessage(dir, id string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer listener.Close()
	bell := filepath.Join(dir, bellFile)
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	if err := os.WriteFile(bell, []byte(port), 0o600); err != nil {
		return "", err
	}
	defer os.Remove(bell)
	for {
		// The bell is published before this check, so a message stored at any
		// moment is either seen here or announced by a connection below.
		messages, _, err := takeMessages(dir, maxMessageChars)
		if err != nil {
			return "", err
		}
		if len(messages) > 0 {
			return strings.Join(messages, "\n\n"), nil
		}
		conn, err := listener.Accept()
		if err != nil {
			return "", err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(conn, id)
		conn.Close()
	}
}

// removeStale drops mailboxes of sessions that are long gone.
func removeStale(root string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !e.IsDir() || !validID.MatchString(e.Name()) || time.Since(info.ModTime()) < staleAfter {
			continue
		}
		if ring(filepath.Join(root, e.Name()), e.Name()) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(root, e.Name()))
	}
}
