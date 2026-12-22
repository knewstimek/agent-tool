package main

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const stdioServerEnv = "AGENT_TEST_STDIO_SERVER"

// TestStdioServerProcess is the server half of TestStdioProtocolVersions.
func TestStdioServerProcess(t *testing.T) {
	if os.Getenv(stdioServerEnv) == "" {
		t.Skip("runs only as a child process")
	}
	os.Args = os.Args[:1]
	main()
}

// The real binary must serve clients on both sides of the 2026-07-28 protocol
// change: relative paths follow the client's root, and a large write must not
// end the session.
func TestStdioProtocolVersions(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			home, launch, project := t.TempDir(), t.TempDir(), t.TempDir()
			for dir, text := range map[string]string{launch: "launch directory", project: "project root"} {
				if err := os.WriteFile(filepath.Join(dir, "where.txt"), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestStdioServerProcess$")
			cmd.Dir = launch
			cmd.Env = append(os.Environ(), stdioServerEnv+"=1", "AGENT_TOOL_PROFILE=core",
				"HOME="+home, "USERPROFILE="+home, "APPDATA="+home, "XDG_CONFIG_HOME="+home)

			client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
			path := filepath.ToSlash(project)
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			client.AddRoots(&mcp.Root{URI: (&url.URL{Scheme: "file", Path: path}).String()})
			peer, err := client.Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, &mcp.ClientSessionOptions{ProtocolVersion: version})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = peer.Close() })
			if got := peer.InitializeResult().ProtocolVersion; got != version {
				t.Fatalf("negotiated %s, want %s", got, version)
			}
			call := func(name string, args map[string]any) string {
				t.Helper()
				res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
				if err != nil || res.IsError {
					t.Fatalf("%s: %v %+v", name, err, res)
				}
				return res.Content[0].(*mcp.TextContent).Text
			}

			if got := call("read", map[string]any{"file_path": "where.txt"}); !strings.Contains(got, "project root") {
				t.Fatalf("relative read did not use the client root: %s", got)
			}
			const size = 17 << 20
			call("write", map[string]any{"file_path": "large.txt", "content": strings.Repeat("x", size)})
			info, err := os.Stat(filepath.Join(project, "large.txt"))
			if err != nil || info.Size() != size {
				t.Fatalf("large write: %v %v", info, err)
			}
			call("read", map[string]any{"file_path": "where.txt"})
		})
	}
}
