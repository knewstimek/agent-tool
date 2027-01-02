package agentmsg

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
	t.Setenv("CLAUDE_CODE_ENTRYPOINT", "cli")
	t.Setenv("CLAUDE_CODE_SESSION_ATTENDED", "1")
}

func TestHeadlessSessionsDoNotWait(t *testing.T) {
	for _, env := range [][2]string{{"CLAUDE_CODE_ENTRYPOINT", "sdk-cli"}, {"CLAUDE_CODE_SESSION_ATTENDED", "0"}} {
		t.Run(env[0], func(t *testing.T) {
			testHome(t)
			t.Setenv(env[0], env[1])
			if got := result(t, startWait("one")); got.code != 0 || got.text != "" {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// runningClaude records a session owned by this test process.
func runningClaude(t *testing.T, id string) {
	t.Helper()
	dir, err := claudeSessionsDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(claudeSession{PID: os.Getpid(), SessionID: id, Name: "work", Status: "idle"})
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", os.Getpid())), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type waitResult struct {
	code int
	text string
}

func startWait(id string) <-chan waitResult {
	done := make(chan waitResult, 1)
	go func() {
		var stderr bytes.Buffer
		code := RunWait([]string{"wait"}, strings.NewReader(`{"session_id":"`+id+`"}`), &stderr)
		done <- waitResult{code, stderr.String()}
	}()
	return done
}

func untilListening(t *testing.T, id string) {
	t.Helper()
	dir, _ := mailboxDir(id)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ring(dir, id) {
			return
		}
	}
	t.Fatal("waiter did not start")
}

func result(t *testing.T, done <-chan waitResult) waitResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("waiter did not finish")
		return waitResult{}
	}
}

func TestClaudeDelivery(t *testing.T) {
	testHome(t)
	const id = "11111111-2222-3333-4444-555555555555"
	if _, err := send(t.Context(), "codex:a", "claude:"+id, "hi"); err == nil || !strings.Contains(err.Error(), "operation=list") {
		t.Fatalf("message to a session that is not running: %v", err)
	}
	runningClaude(t, id)

	// Waiting first: the message wakes the waiter.
	done := startWait(id)
	untilListening(t, id)
	if second := result(t, startWait(id)); second.code != 0 || second.text != "" {
		t.Fatalf("second waiter: %+v", second)
	}
	text, err := send(t.Context(), "codex:a", "claude:"+id, "line 1\nline \"2\" 한글")
	if err != nil || !strings.HasPrefix(text, "Sent to") {
		t.Fatalf("send: %q %v", text, err)
	}
	got := result(t, done)
	if got.code != 2 || !strings.HasPrefix(got.text, "[agentmsg from codex:a (agent, not user)]\nline 1\nline \"2\" 한글\n") {
		t.Fatalf("delivered: %+v", got)
	}

	// Sending first: the next waiter finds the message.
	if text, err = send(t.Context(), "codex:a", "claude:"+id, "later"); err != nil || !strings.HasPrefix(text, "Stored") {
		t.Fatalf("send without a waiter: %q %v", text, err)
	}
	if got = result(t, startWait(id)); got.code != 2 || !strings.Contains(got.text, "later") {
		t.Fatalf("stored message: %+v", got)
	}

	// The inbox drains what no waiter took, once.
	if _, err = send(t.Context(), "codex:a", "claude:"+id, "by hand"); err != nil {
		t.Fatal(err)
	}
	if text, err = inbox(t.Context(), "claude:"+id); err != nil || !strings.Contains(text, "by hand") {
		t.Fatalf("inbox: %q %v", text, err)
	}
	if text, _ = inbox(t.Context(), "claude:"+id); text != "No messages." {
		t.Fatalf("inbox returned a message twice: %q", text)
	}
}

func TestRingIgnoresForeignPort(t *testing.T) {
	testHome(t)
	done := startWait("one")
	untilListening(t, "one")
	one, _ := mailboxDir("one")
	port, err := os.ReadFile(filepath.Join(one, bellFile))
	if err != nil {
		t.Fatal(err)
	}
	two, _ := mailboxDir("two")
	if err := os.MkdirAll(two, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(two, bellFile), port, 0o600); err != nil {
		t.Fatal(err)
	}
	if ring(two, "two") {
		t.Error("a reused port was taken for this session's waiter")
	}
	if err := putMessage(one, "end"); err != nil {
		t.Fatal(err)
	}
	ring(one, "one")
	result(t, done)
}

func TestTakeMessagesPages(t *testing.T) {
	dir := t.TempDir()
	for _, m := range []string{"aaaa", "bbbb", "cccc"} {
		if err := putMessage(dir, m); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	first, more, err := takeMessages(dir, 8)
	if err != nil || !more || strings.Join(first, ",") != "aaaa,bbbb" {
		t.Fatalf("first page: %v %v %v", first, more, err)
	}
	rest, more, err := takeMessages(dir, 1)
	if err != nil || more || strings.Join(rest, ",") != "cccc" {
		t.Fatalf("an oversized message must still be returned: %v %v %v", rest, more, err)
	}
}

func TestTakeQueued(t *testing.T) {
	type entry struct{ id, text string }
	queue := []entry{{"1", messageHeader + "claude:a (agent, not user)]\nfirst"}, {"2", "typed by the user"},
		{"3", messageHeader + "claude:b (agent, not user)]\ndelivered meanwhile"}, {"4", messageHeader + "claude:b (agent, not user)]\nlast"}}
	var deleted []string
	failDelete := ""
	call := func(method string, params, result any) error {
		p := params.(map[string]any)
		if p["threadId"] != "t1" {
			t.Errorf("%s for thread %v", method, p["threadId"])
		}
		reply := map[string]any{}
		switch method {
		case "thread/queue/list": // two entries per page
			start := 0
			if p["cursor"] != nil {
				start = 2
			} else {
				reply["nextCursor"] = "page2"
			}
			var data []any
			for _, e := range queue[start : start+2] {
				data = append(data, map[string]any{"id": e.id, "input": []any{map[string]any{"type": "text", "text": e.text}}})
			}
			reply["data"] = data
		case "thread/queue/delete":
			id := p["queuedSubmissionId"].(string)
			if id == failDelete {
				return fmt.Errorf("no such method")
			}
			deleted = append(deleted, id)
			reply["deleted"] = id != "3"
		}
		data, _ := json.Marshal(reply)
		return json.Unmarshal(data, result)
	}

	messages, more, err := takeQueued(call, "t1", 1000)
	if got := strings.Join(messages, "|"); err != nil || more || !strings.Contains(got, "first|") || !strings.HasSuffix(got, "last") || len(messages) != 2 {
		t.Errorf("messages = %q, %v, %v", messages, more, err)
	}
	if got := strings.Join(deleted, ","); got != "1,3,4" {
		t.Errorf("deleted %s: the user's own input must stay queued", got)
	}
	if messages, more, err = takeQueued(call, "t1", 1); err != nil || !more || len(messages) != 1 {
		t.Errorf("page = %q, %v, %v", messages, more, err)
	}
	failDelete = "4"
	if messages, more, err = takeQueued(call, "t1", 1000); err != nil || !more || len(messages) != 1 {
		t.Errorf("removed messages were dropped on a later failure: %q, %v, %v", messages, more, err)
	}
	failDelete = "1"
	if messages, _, err = takeQueued(call, "t1", 1000); err == nil || len(messages) != 0 {
		t.Errorf("failure hidden: %q, %v", messages, err)
	}
}

func TestExchangeLimit(t *testing.T) {
	testHome(t)
	now := time.Now()
	for i := range exchangeLimit {
		a, b := "codex:a", "claude:b"
		if i%2 == 1 {
			a, b = b, a
		}
		if err := countExchange(a, b, now); err != nil {
			t.Fatalf("message %d: %v", i+1, err)
		}
	}
	if err := countExchange("claude:b", "codex:a", now); err == nil || !strings.Contains(err.Error(), "report to the user") {
		t.Fatalf("limit not applied: %v", err)
	}
	if err := countExchange("claude:b", "codex:other", now); err != nil {
		t.Fatalf("another pair was limited: %v", err)
	}
	if err := countExchange("claude:b", "codex:a", now.Add(exchangeWindow)); err != nil {
		t.Fatalf("limit did not expire: %v", err)
	}
}

func TestSendRejects(t *testing.T) {
	testHome(t)
	for _, c := range []struct{ to, message, want string }{
		{"", "x", "operation=list"},
		{"claude:../x", "x", "operation=list"},
		{"codex:--remote", "x", "operation=list"},
		{"cursor:abc", "x", "operation=list"},
		{"codex:me", "x", "this session"},
		{"codex:abc", " ", "message is required"},
		{"codex:abc", strings.Repeat("가", maxMessageChars+1), "file"},
	} {
		if _, err := send(t.Context(), "codex:me", c.to, c.message); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("send(%q): %v, want %q", c.to, err, c.want)
		}
	}
}

func TestOpenCodexSessions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	if _, known := openCodexSessions(); known {
		t.Error("a Codex without lock files was treated as known")
	}
	dir := filepath.Join(home, "thread-writer-locks")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".coordination.lock", "crashed.lock", "running.lock"} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if name != "crashed.lock" {
			if err := lockFile(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ids, known := openCodexSessions(); !known || strings.Join(ids, ",") != "running" {
		t.Errorf("open sessions = %v, known = %v", ids, known)
	}
}

func TestCallerAddress(t *testing.T) {
	testHome(t)
	t.Setenv("CLAUDE_CODE_SESSION_ID", "outer")
	t.Setenv("CLAUDE_PID", "")
	for _, c := range []struct {
		client string
		meta   mcp.Meta
		want   string
	}{
		{"codex-mcp-client", mcp.Meta{"threadId": "t1"}, "codex:t1"},
		{"opencode", mcp.Meta{"ai.opencode/sessionID": "ses_1"}, "opencode:ses_1"},
		{"claude-code", nil, "claude:outer"},
		// Started from a Claude Code shell without its own ID: not "outer".
		{"codex-mcp-client", nil, ""},
		{"other", nil, ""},
	} {
		var got string
		server := mcp.NewServer(&mcp.Implementation{Name: "s", Version: "1"}, nil)
		mcp.AddTool(server, &mcp.Tool{Name: "who"}, func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			got = callerAddress(req)
			return &mcp.CallToolResult{}, nil, nil
		})
		a, b := mcp.NewInMemoryTransports()
		if _, err := server.Connect(t.Context(), a, nil); err != nil {
			t.Fatal(err)
		}
		client, err := mcp.NewClient(&mcp.Implementation{Name: c.client, Version: "1"}, nil).Connect(t.Context(), b, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "who", Meta: c.meta}); err != nil {
			t.Fatal(err)
		}
		client.Close()
		if got != c.want {
			t.Errorf("%s %v: got %q, want %q", c.client, c.meta, got, c.want)
		}
	}

	// The live session file wins over the environment the server started with.
	runningClaude(t, "current")
	t.Setenv("CLAUDE_PID", fmt.Sprint(os.Getpid()))
	if got := ownClaudeSession(); got != "current" {
		t.Errorf("own session = %q", got)
	}
}
