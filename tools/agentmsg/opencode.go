package agentmsg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type process struct {
	args []string
	dir  string
}

type openCodeTab struct {
	ID    string `json:"sessionID"`
	Title string `json:"title"`
	dir   string
}

type openCodeScope struct {
	Tabs []openCodeTab `json:"tabs"`
}

// openCodeCommands are the subcommands of opencode. Only a start without one
// opens the interface that shows tabs.
var openCodeCommands = strings.Fields("upgrade update uninstall acp api debug auth mcp plugin models stats mini run session " +
	"service reload machine pair serve")

func showsOpenCodeTabs(args []string) bool {
	for i := 1; i < len(args); i++ {
		flag, _, inline := strings.Cut(args[i], "=")
		switch flag {
		case "--standalone", "--server":
			return false // another server, whose sessions this one does not know
		case "--session", "-s", "--prompt", "-p", "--log-level":
			if !inline {
				i++
			}
		default:
			if !strings.HasPrefix(flag, "-") {
				return !slices.Contains(openCodeCommands, flag)
			}
		}
	}
	return true
}

// openCodeTabs returns the sessions shown by running OpenCode windows. The
// server does not know its windows, and the tab file keeps the tabs of closed
// ones, so tabs count only while OpenCode runs in their directory. known is
// false when this OpenCode has no tab file or processes cannot be inspected.
func openCodeTabs() (tabs []openCodeTab, known bool) {
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, false
		}
		state = filepath.Join(home, ".local", "state")
	}
	// One file per release channel: the one in use was written last.
	paths, _ := filepath.Glob(filepath.Join(state, "opencode", "*", "tui", "tabs.json"))
	var data []byte
	var newest time.Time
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && info.ModTime().After(newest) {
			if content, err := os.ReadFile(path); err == nil {
				data, newest = content, info.ModTime()
			}
		}
	}
	var file struct {
		Global openCodeScope            `json:"global"`
		Cwd    map[string]openCodeScope `json:"cwd"`
	}
	if json.Unmarshal(data, &file) != nil {
		return nil, false
	}
	processes, err := runningProcesses("opencode")
	if err != nil {
		return nil, false
	}
	return tabsOfWindows(processes, file.Global, file.Cwd), true
}

func tabsOfWindows(processes []process, global openCodeScope, cwd map[string]openCodeScope) (tabs []openCodeTab) {
	add := func(scope openCodeScope, dir string) {
		for _, tab := range scope.Tabs {
			if !slices.ContainsFunc(tabs, func(t openCodeTab) bool { return t.ID == tab.ID }) {
				tab.dir = dir
				tabs = append(tabs, tab)
			}
		}
	}
	for _, p := range processes {
		if !showsOpenCodeTabs(p.args) {
			continue
		}
		for dir, scope := range cwd {
			if sameDir(dir, p.dir) {
				add(scope, dir)
			}
		}
		add(global, "")
	}
	return tabs
}

func sameDir(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	return a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b)
}

func listOpenCode(ctx context.Context, limit int, closed bool) ([]session, error) {
	open, known := openCodeTabs()
	fetch := limit
	if known && !closed {
		if len(open) == 0 {
			return nil, nil
		}
		fetch = maxListLimit // open sessions can be older than the newest closed ones
	}
	cmd, err := openCodeCommand(ctx, "api", "session.list", "--param", "limit="+strconv.Itoa(fetch),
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
		state := ""
		if known {
			state = "closed"
			if i := slices.IndexFunc(open, func(t openCodeTab) bool { return t.ID == d.ID }); i >= 0 {
				state = "open"
				open = slices.Delete(open, i, i+1)
			} else if !closed {
				continue
			}
		}
		sessions = append(sessions, session{id: d.ID, title: d.Title, dir: d.Location.Directory, state: state, updated: time.UnixMilli(d.Time.Updated)})
	}
	for _, tab := range open {
		sessions = append(sessions, session{id: tab.ID, title: tab.Title, dir: tab.dir, state: "open"})
	}
	return sessions[:min(limit, len(sessions))], nil
}

func sendOpenCode(ctx context.Context, id, text string) (string, error) {
	// steer reaches a working session before its next model call. queue would
	// hold the message until all its work is done.
	text += "\n\n(If you are in the middle of work, go on with it unless this message changes it.)"
	body, err := json.Marshal(map[string]string{"text": text, "delivery": "steer"})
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
	sent := "Sent to opencode:" + id + "."
	if open, known := openCodeTabs(); known && !slices.ContainsFunc(open, func(t openCodeTab) bool { return t.ID == id }) {
		sent += " No window shows that session: it works on the message in the background, unseen by the user."
	}
	return sent, nil
}
