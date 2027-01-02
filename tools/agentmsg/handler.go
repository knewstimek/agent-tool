// Package agentmsg passes messages between local Claude Code, Codex and
// OpenCode sessions. Codex and OpenCode take messages through their own CLIs;
// Claude Code gets a mailbox that a hook waits on (see mailbox.go).
package agentmsg

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// Bounded by the Windows command line (codex and opencode take the text as
	// an argument) and by what Claude Code shows of a hook's output.
	maxMessageChars = 8000

	messageHeader = "[agentmsg from "

	defaultListLimit = 10
	maxListLimit     = 50
)

type Input struct {
	Operation string `json:"operation" jsonschema:"list, send or inbox,required"`
	To        string `json:"to,omitempty" jsonschema:"send: address from list, such as codex:ID, claude:ID or opencode:ID"`
	Message   string `json:"message,omitempty" jsonschema:"send: text, max 8000 characters. For more, write a file and send its path"`
	App       string `json:"app,omitempty" jsonschema:"list: only claude, codex or opencode. Default: all"`
	Closed    bool   `json:"closed,omitempty" jsonschema:"list: also show closed Codex and OpenCode sessions. Default: false"`
	Limit     int    `json:"limit,omitempty" jsonschema:"list: newest sessions per app. Default: 10, max: 50"`
}

type Output struct {
	Result string `json:"result"`
}

// Session IDs become file names and command arguments.
var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func Handle(ctx context.Context, req *mcp.CallToolRequest, input Input) (*mcp.CallToolResult, Output, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	self := callerAddress(req)
	var text string
	var err error
	switch op := strings.ToLower(strings.TrimSpace(input.Operation)); op {
	case "list":
		text, err = list(ctx, self, strings.ToLower(strings.TrimSpace(input.App)), input.Limit, input.Closed)
	case "send":
		text, err = send(ctx, self, input.To, input.Message)
	case "inbox":
		text, err = inbox(ctx, self)
	default:
		err = fmt.Errorf("unknown operation %q: use list, send (to, message) or inbox", op)
	}
	if err != nil {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}, IsError: true}, Output{}, nil
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, Output{Result: text}, nil
}

func Register(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{
		Name: "agentmsg",
		Description: `Message another local Claude Code, Codex or OpenCode session, or find its address.
Operations: list, send, inbox. To answer a message headed [agentmsg from ADDRESS ...], use operation=send with to=ADDRESS, and only when an answer is needed. To see answers before your turn ends, use operation=inbox.`,
	}, Handle)
}

// callerAddress is the reply address of the session making this call. The
// client name decides which source to trust: a Codex or OpenCode started from
// a Claude Code shell inherits CLAUDE_CODE_SESSION_ID.
func callerAddress(req *mcp.CallToolRequest) string {
	if req == nil || req.Params == nil {
		return ""
	}
	client := ""
	if req.Session != nil {
		if p := req.Session.InitializeParams(); p != nil && p.ClientInfo != nil {
			client = strings.ToLower(p.ClientInfo.Name)
		}
	}
	app, id := "", ""
	switch {
	case strings.HasPrefix(client, "codex"):
		app = "codex"
		id, _ = req.Params.Meta["threadId"].(string)
	case strings.HasPrefix(client, "opencode"):
		app = "opencode"
		id, _ = req.Params.Meta["ai.opencode/sessionID"].(string)
	case strings.HasPrefix(client, "claude"):
		app, id = "claude", ownClaudeSession()
	}
	if !validID.MatchString(id) {
		return ""
	}
	return app + ":" + id
}

func send(ctx context.Context, self, to, message string) (string, error) {
	app, id, _ := strings.Cut(strings.TrimSpace(to), ":")
	app = strings.ToLower(app)
	if !validID.MatchString(id) || (app != "claude" && app != "codex" && app != "opencode") {
		return "", fmt.Errorf("to must be claude:ID, codex:ID or opencode:ID, got %q. Use operation=list to find addresses", to)
	}
	to = app + ":" + id
	if strings.TrimSpace(message) == "" {
		return "", fmt.Errorf("message is required for operation=send")
	}
	if n := utf8.RuneCountInString(message); n > maxMessageChars {
		return "", fmt.Errorf("message is %d characters, max %d. Write it to a file and send the path", n, maxMessageChars)
	}
	if strings.ContainsRune(message, 0) {
		return "", fmt.Errorf("message contains a NUL character. Send text only")
	}
	if to == self {
		return "", fmt.Errorf("%s is this session. Use operation=list to find another one", to)
	}
	from := self
	if from == "" {
		from = "unknown session"
	}
	if err := countExchange(from, to, time.Now()); err != nil {
		return "", err
	}
	text := messageHeader + from + " (agent, not user)]\n" + message
	switch app {
	case "codex":
		return sendCodex(ctx, id, text)
	case "opencode":
		return sendOpenCode(ctx, id, text)
	default:
		return sendClaude(id, text)
	}
}

func inbox(ctx context.Context, self string) (string, error) {
	app, id, _ := strings.Cut(self, ":")
	var messages []string
	var more bool
	switch app {
	case "claude":
		dir, err := mailboxDir(id)
		if err != nil {
			return "", err
		}
		if messages, more, err = takeMessages(dir, common.DefaultOutputChars/2); err != nil {
			return "", err
		}
	case "codex":
		var err error
		if messages, more, err = takeCodexMessages(ctx, id, common.DefaultOutputChars/2); err != nil {
			return "", fmt.Errorf("cannot read the Codex queue: %w. No message is lost: end the turn and they arrive in the conversation", err)
		}
	case "opencode":
		return "No inbox for opencode: messages arrive in the conversation by themselves, also while you work.", nil
	default:
		return "", fmt.Errorf("cannot tell which session this is, so it has no inbox")
	}
	if len(messages) == 0 {
		return "No messages.", nil
	}
	text := strings.Join(messages, "\n\n")
	if more {
		text += "\n\n(more messages: call inbox again)"
	}
	return text, nil
}

const (
	exchangeLimit  = 20
	exchangeWindow = 5 * time.Minute
)

// countExchange stops two agents from answering each other forever. Both
// directions share one count, kept on disk because the two sessions run
// separate servers.
func countExchange(a, b string, now time.Time) error {
	root, err := dataDir()
	if err != nil {
		return err
	}
	if a > b {
		a, b = b, a
	}
	path := filepath.Join(root, "pairs", strings.NewReplacer(":", "-", " ", "-").Replace(a+"_"+b)+".json")
	var recent, kept []int64
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &recent)
	}
	for _, t := range recent {
		if now.Sub(time.UnixMilli(t)) < exchangeWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= exchangeLimit {
		return fmt.Errorf("not sent: these two sessions exchanged %d messages in %d minutes. Stop here and report to the user instead of retrying",
			len(kept), int(exchangeWindow.Minutes()))
	}
	data, err := json.Marshal(append(kept, now.UnixMilli()))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func list(ctx context.Context, self, app string, limit int, closed bool) (string, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	limit = min(limit, maxListLimit)
	sources := []struct {
		app string
		get func(context.Context, int) ([]session, error)
	}{{"claude", listClaude}, {"codex", func(ctx context.Context, limit int) ([]session, error) {
		return listCodex(ctx, limit, closed)
	}}, {"opencode", func(ctx context.Context, limit int) ([]session, error) {
		return listOpenCode(ctx, limit, closed)
	}}}

	sections := make([]string, len(sources))
	var wg sync.WaitGroup
	matched := false
	for i, src := range sources {
		if app != "" && app != src.app {
			continue
		}
		matched = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			sessions, err := src.get(ctx, limit)
			var b strings.Builder
			fmt.Fprintf(&b, "## %s\n", src.app)
			if err != nil {
				fmt.Fprintf(&b, "unavailable: %v\n", err)
			} else if len(sessions) == 0 {
				b.WriteString("no sessions\n")
			}
			if err == nil && src.app != "claude" && !closed {
				defer func() { sections[i] += "(closed sessions are left out: closed=true shows them)\n" }()
			}
			for _, s := range sessions {
				b.WriteString(s.line(src.app, self))
			}
			sections[i] = b.String()
		}()
	}
	if !matched {
		return "", fmt.Errorf("unknown app %q: use claude, codex or opencode", app)
	}
	wg.Wait()
	return strings.TrimSpace(strings.Join(sections, "")), nil
}

type session struct {
	id, title, dir, state string
	updated               time.Time
}

func (s session) line(app, self string) string {
	address := app + ":" + s.id
	state := s.state
	if address == self {
		state = "this session"
	}
	if state != "" {
		state = " [" + state + "]"
	}
	title := []rune(strings.Join(strings.Fields(s.title), " "))
	if len(title) > 80 {
		title = append(title[:77], []rune("...")...)
	}
	updated := "-"
	if !s.updated.IsZero() {
		updated = s.updated.Local().Format("2006-01-02 15:04")
	}
	return fmt.Sprintf("%s%s %s | %s | %s\n", address, state, updated, s.dir, string(title))
}
