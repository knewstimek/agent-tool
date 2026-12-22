package common

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRequestWorkspaceAcrossProtocolVersions(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	old := GetWorkspace()
	t.Cleanup(func() { SetWorkspace(old) })
	root, configured := t.TempDir(), t.TempDir()

	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		for _, tc := range []struct {
			name      string
			roots     bool
			workspace string
			want      string
		}{
			{"client root", true, "", root},
			{"client without roots", false, "", cwd},
			{"configured workspace wins", true, configured, configured},
		} {
			t.Run(version+"/"+tc.name, func(t *testing.T) {
				SetWorkspace(tc.workspace)
				var runs atomic.Int32
				server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "test"}, nil)
				SafeAddTool(server, &mcp.Tool{Name: "where"}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, struct{}, error) {
					runs.Add(1)
					return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: RequestWorkspace(ctx, req)}}}, struct{}{}, nil
				})
				opts := &mcp.ClientOptions{}
				if !tc.roots {
					opts.Capabilities = &mcp.ClientCapabilities{}
				}
				client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, opts)
				if tc.roots {
					client.AddRoots(&mcp.Root{URI: "file:///" + strings.TrimPrefix(filepath.ToSlash(root), "/")})
				}
				a, b := mcp.NewInMemoryTransports()
				session, err := server.Connect(t.Context(), a, nil)
				if err != nil {
					t.Fatal(err)
				}
				peer, err := client.Connect(t.Context(), b, &mcp.ClientSessionOptions{ProtocolVersion: version})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = peer.Close(); _ = session.Wait() })

				res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "where"})
				if err != nil || res.IsError {
					t.Fatalf("%v %+v", err, res)
				}
				if got := res.Content[0].(*mcp.TextContent).Text; got != tc.want {
					t.Errorf("workspace = %q, want %q", got, tc.want)
				}
				if runs.Load() != 1 {
					t.Errorf("handler ran %d times, want 1", runs.Load())
				}
			})
		}
	}
}
