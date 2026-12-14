package analyze

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"agent-tool/common"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The zero value keeps the original global paths. A scope belongs to one
// request, including nested replay, never to the server or active session.
type storageScope string

const globalStorage storageScope = ""

func (in *AnalyzeInput) bindStorage(ctx context.Context, req *mcp.CallToolRequest, op string) error {
	q := in.Project
	if q == nil {
		if op == "project" {
			return fmt.Errorf("project requires action and options")
		}
		return nil
	}
	if op != "project" {
		if q.Storage == "" || !reflect.DeepEqual(*q, ProjectOptions{Storage: q.Storage, Root: q.Root}) {
			return fmt.Errorf("only project.storage and project.root apply outside operation=project")
		}
		in.Project = nil
	}
	switch q.Storage {
	case "", "global":
		if q.Root != "" {
			return fmt.Errorf("project.root requires storage=local")
		}
		return nil
	case "local":
	default:
		return fmt.Errorf("project.storage must be global or local")
	}
	root := q.Root
	if root == "" {
		root = "."
	}
	root, err := common.ResolveRequestPath(ctx, req, root)
	if err != nil {
		return err
	}
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("project.root must be a directory")
	}
	in.scope = storageScope(root)
	if !commonAllowAnnotationPath(in.scope.dir()) {
		return fmt.Errorf("local storage symlink not allowed")
	}
	return nil
}

func (s storageScope) dir() string { return filepath.Join(string(s), ".agent-tool") }
func (s storageScope) init() error {
	if s == globalStorage {
		return nil
	}
	dir := s.dir()
	if err := common.CheckDangerousPath(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, ".gitignore"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, werr := f.WriteString("*\n")
	if err = f.Close(); werr != nil {
		return werr
	}
	return err
}

// Keep database paths and file-derived keys stable when the folder moves.
func (s storageScope) stored(path string) (string, error) {
	if s == globalStorage {
		return path, nil
	}
	rel, err := filepath.Rel(string(s), path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("local path must be inside project.root")
	}
	return filepath.ToSlash(rel), nil
}
func (s storageScope) resolve(ctx context.Context, req *mcp.CallToolRequest, path string) (string, error) {
	if s == globalStorage || path == "" {
		return common.ResolveRequestPath(ctx, req, path)
	}
	var err error
	if strings.HasPrefix(path, "@") {
		path, err = common.ResolveRequestPath(ctx, req, path)
		if err != nil {
			return "", err
		}
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(string(s), path)
	}
	path = filepath.Clean(path)
	if _, err = s.stored(path); err != nil {
		return "", err
	}
	if !commonAllowAnnotationPath(path) {
		return "", fmt.Errorf("local path symlink not allowed")
	}
	return path, nil
}
func (s storageScope) restore(path string) (string, error) {
	if s == globalStorage {
		return path, nil
	}
	path = filepath.FromSlash(path)
	if !filepath.IsLocal(path) {
		return "", fmt.Errorf("invalid stored project path")
	}
	path = filepath.Join(string(s), path)
	if !commonAllowAnnotationPath(path) {
		return "", fmt.Errorf("local path symlink not allowed")
	}
	return path, nil
}
