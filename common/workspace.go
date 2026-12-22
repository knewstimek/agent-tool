package common

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RequestWorkspace returns the explicit configured workspace, then the first
// local MCP root advertised by the client, then the server process directory.
// This makes relative paths follow the agent's project instead of the often
// unrelated directory from which the MCP server happened to be launched.
func RequestWorkspace(ctx context.Context, req *mcp.CallToolRequest) string {
	if state := operationFor(ctx); state != nil {
		state.rootOnce.Do(func() { state.root = requestWorkspace(ctx, req) })
		return state.root
	}
	return requestWorkspace(ctx, req)
}

func requestWorkspace(ctx context.Context, req *mcp.CallToolRequest) string {
	if configured := GetWorkspace(); configured != "" {
		return configured
	}
	for _, root := range clientRoots(ctx, req) {
		if path, err := FileURIPath(root.URI); err == nil && path != "" {
			return path
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

const (
	rootsRequestID = "roots"
	// From this protocol version on, a server may not send roots/list. It
	// answers the tool call with an input request instead, and the client
	// repeats the call with the roots attached.
	embeddedRootsVersion = "2026-07-28"
)

func clientRoots(ctx context.Context, req *mcp.CallToolRequest) []*mcp.Root {
	if attached := attachedRoots(req); attached != nil {
		return attached.Roots
	}
	if !declaresRoots(req) || req.ProtocolVersion() >= embeddedRootsVersion {
		return nil
	}
	result, err := req.Session.ListRoots(ctx, nil)
	if err != nil {
		return nil
	}
	return result.Roots
}

func attachedRoots(req *mcp.CallToolRequest) *mcp.ListRootsResult {
	if req == nil || req.Params == nil {
		return nil
	}
	roots, _ := req.Params.InputResponses[rootsRequestID].(*mcp.ListRootsResult)
	return roots
}

func declaresRoots(req *mcp.CallToolRequest) bool {
	if req == nil || req.Session == nil {
		return false
	}
	capabilities := req.ClientCapabilities()
	return capabilities != nil && capabilities.RootsV2 != nil
}

// rootsInputRequest returns the reply that asks the client for its roots, or
// nil when the call can run now. Send it before the handler starts: the client
// repeats the whole call, so a handler that already ran would run twice.
func rootsInputRequest(req *mcp.CallToolRequest) *mcp.CallToolResult {
	if GetWorkspace() != "" || attachedRoots(req) != nil || !declaresRoots(req) || req.ProtocolVersion() < embeddedRootsVersion {
		return nil
	}
	return &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{rootsRequestID: &mcp.ListRootsParams{}}}
}

// ResolveRequestPath resolves a local relative path against RequestWorkspace.
func ResolveRequestPath(ctx context.Context, req *mcp.CallToolRequest, path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("path is empty")
	}
	if strings.HasPrefix(path, "@") {
		return ExpandDirectoryAlias(DirectoryAliasMap(ctx, req, LocalAliasScope(ctx, req)), path, func(base, tail string) string { return filepath.Join(base, tail) })
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	return filepath.Abs(filepath.Join(RequestWorkspace(ctx, req), path))
}

// DisplayPath shortens paths inside root without disguising paths outside it.
// It only changes presentation; callers must keep using the resolved I/O path.
func DisplayPath(root, path string) string {
	if root == "" || path == "" || !filepath.IsAbs(path) {
		return path
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	return filepath.ToSlash(rel)
}

func DisplayRequestPath(ctx context.Context, req *mcp.CallToolRequest, path string) string {
	root := RequestWorkspace(ctx, req)
	return DisplayPathWithAliases(root, path, DirectoryAliasMap(ctx, req, "local:"+root))
}

// FileURIPath converts an MCP file:// root URI into a native filesystem path.
func FileURIPath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", err
	}
	if u.Scheme != "file" {
		return "", fmt.Errorf("unsupported root URI scheme %q", u.Scheme)
	}
	path, err := url.PathUnescape(u.EscapedPath())
	if err != nil {
		return "", err
	}
	if u.Host != "" && u.Host != "localhost" {
		path = "//" + u.Host + path
	}
	if runtime.GOOS == "windows" && len(path) >= 3 && path[0] == '/' && path[2] == ':' {
		path = path[1:]
	}
	return filepath.Clean(filepath.FromSlash(path)), nil
}
