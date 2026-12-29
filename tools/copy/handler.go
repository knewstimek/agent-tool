package copy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type CopyInput struct {
	Source      string `json:"source,omitempty" jsonschema:"Source file or directory,required"`
	Destination string `json:"destination,omitempty" jsonschema:"Destination path,required"`
	// Aliases for compatibility with agents that use short names
	Src       string      `json:"src,omitempty" jsonschema:"Alias for source"`
	Dst       string      `json:"dst,omitempty" jsonschema:"Alias for destination"`
	Overwrite interface{} `json:"overwrite,omitempty" jsonschema:"Overwrite existing destination (default false)"`
	DryRun    interface{} `json:"dry_run,omitempty" jsonschema:"Preview only (default false)"`
}

type CopyOutput struct {
	Result string `json:"result"`
}

func Handle(ctx context.Context, req *mcp.CallToolRequest, input CopyInput) (*mcp.CallToolResult, CopyOutput, error) {
	// Accept both JSON boolean and string "true"/"false" for overwrite/dry_run.
	// Some MCP clients (e.g. Claude Code) pass boolean parameters as strings.
	overwrite := common.FlexBool(input.Overwrite)
	dryRun := common.FlexBool(input.DryRun)

	// Merge short-name aliases (src/dst) for agents that use them
	if input.Source == "" && input.Src != "" {
		input.Source = input.Src
	}
	if input.Destination == "" && input.Dst != "" {
		input.Destination = input.Dst
	}

	if input.Source == "" || input.Destination == "" {
		return errorResult("both source and destination are required")
	}
	var err error
	input.Source, err = common.ResolveRequestPath(ctx, req, input.Source)
	if err != nil {
		return errorResult(fmt.Sprintf("cannot resolve source: %v", err))
	}
	input.Destination, err = common.ResolveRequestPath(ctx, req, input.Destination)
	if err != nil {
		return errorResult(fmt.Sprintf("cannot resolve destination: %v", err))
	}

	srcCleaned := filepath.Clean(input.Source)
	dstCleaned := filepath.Clean(input.Destination)

	// Block ".." traversal
	for _, p := range []string{srcCleaned, dstCleaned} {
		for _, part := range strings.Split(filepath.ToSlash(p), "/") {
			if part == ".." {
				return errorResult("path traversal (..) is not allowed")
			}
		}
	}

	if srcCleaned == dstCleaned {
		return errorResult("source and destination are the same")
	}

	// Check source exists
	srcInfo, err := os.Lstat(srcCleaned)
	if err != nil {
		if os.IsNotExist(err) {
			return errorResult(fmt.Sprintf("source not found: %s", common.DisplayRequestPath(ctx, req, srcCleaned)))
		}
		return errorResult(fmt.Sprintf("cannot access source: %v", err))
	}

	// Reject symlinks when not allowed
	if srcInfo.Mode()&os.ModeSymlink != 0 {
		if !common.GetAllowSymlinks() {
			return errorResult("source is a symlink and allow_symlinks is disabled")
		}
		// Resolve symlink to get actual type (Lstat returns symlink info, not target)
		srcInfo, err = os.Stat(srcCleaned)
		if err != nil {
			return errorResult(fmt.Sprintf("cannot resolve symlink: %v", err))
		}
	}

	// Check destination
	if !overwrite {
		if _, err := os.Stat(dstCleaned); err == nil {
			return errorResult(fmt.Sprintf("destination already exists: %s (use overwrite=true to replace)", common.DisplayRequestPath(ctx, req, dstCleaned)))
		}
	}

	if srcInfo.IsDir() {
		return handleDirCopy(srcCleaned, dstCleaned, dryRun, overwrite, func(p string) string { return common.DisplayRequestPath(ctx, req, p) })
	}
	return handleFileCopy(srcCleaned, dstCleaned, srcInfo, dryRun, func(p string) string { return common.DisplayRequestPath(ctx, req, p) })
}

// handleDirCopy copies a directory recursively.
func handleDirCopy(src, dst string, dryRun, overwrite bool, display func(string) string) (*mcp.CallToolResult, CopyOutput, error) {
	// Prevent copying a directory into itself (either direction).
	// Windows NTFS is case-insensitive, so normalize case before comparison
	// to prevent bypassing via "C:\Foo" vs "C:\foo".
	dstSlash := filepath.ToSlash(dst) + "/"
	srcSlash := filepath.ToSlash(src) + "/"
	if runtime.GOOS == "windows" {
		dstSlash = strings.ToLower(dstSlash)
		srcSlash = strings.ToLower(srcSlash)
	}
	if strings.HasPrefix(dstSlash, srcSlash) {
		return errorResult("cannot copy a directory into itself")
	}
	if strings.HasPrefix(srcSlash, dstSlash) {
		return errorResult("source is inside destination directory")
	}

	const maxCopyFiles = 10000
	var fileCount int
	var totalSize int64

	// WalkDir uses Lstat internally, so d.Type() correctly detects symlinks
	// (unlike filepath.Walk which follows symlinks and hides them).
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Skip symlinks when not allowed.
		// WalkDir uses Lstat, so symlink entries never have IsDir()=true — just skip.
		if d.Type()&os.ModeSymlink != 0 && !common.GetAllowSymlinks() {
			return nil
		}

		if !d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			fileCount++
			if fileCount > maxCopyFiles {
				return fmt.Errorf("too many files (>%d), aborting", maxCopyFiles)
			}
			totalSize += info.Size()
		}
		return nil
	})
	if err != nil {
		return errorResult(fmt.Sprintf("failed to scan source directory: %v", err))
	}

	if dryRun {
		msg := fmt.Sprintf("[DRY RUN] would copy directory: %s → %s\nFiles: %d, Total size: %s",
			display(src), display(dst), fileCount, formatSize(totalSize))
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		}, CopyOutput{Result: msg}, nil
	}

	// Perform actual copy
	copiedFiles, movedAside, removedOld := 0, 0, 0
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Skip symlinks when not allowed.
		// WalkDir uses Lstat, so symlink entries never have IsDir()=true — just skip.
		if d.Type()&os.ModeSymlink != 0 && !common.GetAllowSymlinks() {
			return nil
		}

		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dst, relPath)

		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(dstPath, info.Mode())
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		cr, err := copyFileAtomic(path, dstPath, info.Mode())
		if err != nil {
			return fmt.Errorf("copy %s: %w", relPath, err)
		}
		if cr.RenamedOld != "" {
			movedAside++
			removedOld += RemoveUnusedOld(dstPath)
		}
		copiedFiles++
		return nil
	})
	if err != nil {
		return errorResult(fmt.Sprintf("copy failed: %v", err))
	}

	msg := fmt.Sprintf("OK: copied directory %s → %s (%d files, %s)",
		display(src), display(dst), copiedFiles, formatSize(totalSize))
	if movedAside > 0 {
		msg += fmt.Sprintf("\nWARNING: %d files were locked (in use). Their old versions stay next to them as NAME_old_XXXXXXXX", movedAside)
	}
	msg += removedOldNote(removedOld)
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}, CopyOutput{Result: msg}, nil
}

// handleFileCopy copies a single file.
func handleFileCopy(src, dst string, srcInfo os.FileInfo, dryRun bool, display func(string) string) (*mcp.CallToolResult, CopyOutput, error) {
	if dryRun {
		msg := fmt.Sprintf("[DRY RUN] would copy file: %s → %s\nSize: %s",
			display(src), display(dst), formatSize(srcInfo.Size()))
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		}, CopyOutput{Result: msg}, nil
	}

	// Create parent directories
	dstDir := filepath.Dir(dst)
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return errorResult(fmt.Sprintf("create directory: %v", err))
	}

	cr, err := copyFileAtomic(src, dst, srcInfo.Mode())
	if err != nil {
		return errorResult(fmt.Sprintf("copy failed: %v", err))
	}

	msg := fmt.Sprintf("OK: copied file %s → %s (%s)", display(src), display(dst), formatSize(srcInfo.Size()))
	if cr.RenamedOld != "" {
		msg += fmt.Sprintf("\nWARNING: destination was locked (in use). Old file renamed to: %s", display(cr.RenamedOld))
	}
	msg += removedOldNote(RemoveUnusedOld(dst))
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}, CopyOutput{Result: msg}, nil
}

// copyResult holds the result of a file copy, including any fallback info.
type copyResult struct {
	// RenamedOld is set when the destination was locked and had to be renamed.
	// Contains the path the old file was moved to.
	RenamedOld string
}

// copyFileAtomic copies a file using temp file + rename for atomicity.
// On Windows, if the destination is locked (e.g. running executable),
// it falls back to renaming the locked file aside before replacing it.
func copyFileAtomic(src, dst string, mode os.FileMode) (copyResult, error) {
	srcFile, err := os.Open(src)
	if err != nil {
		return copyResult{}, err
	}
	defer srcFile.Close()

	dstDir := filepath.Dir(dst)
	tmpFile, err := os.CreateTemp(dstDir, ".agent-tool-copy-*.tmp")
	if err != nil {
		return copyResult{}, err
	}
	tmpPath := tmpFile.Name()
	renamed := false
	closed := false
	defer func() {
		if !closed {
			tmpFile.Close()
		}
		if !renamed {
			os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmpFile, srcFile); err != nil {
		return copyResult{}, err
	}
	// Explicit close before chmod/rename — check error to catch deferred write failures
	if err := tmpFile.Close(); err != nil {
		return copyResult{}, err
	}
	closed = true

	// Preserve source permissions
	if err := os.Chmod(tmpPath, mode); err != nil {
		return copyResult{}, err
	}

	renameErr := os.Rename(tmpPath, dst)
	if renameErr == nil {
		renamed = true
		return copyResult{}, nil
	}

	// On Windows, running executables and loaded DLLs cannot be overwritten,
	// but they CAN be renamed. Move the locked file aside, then place the new file.
	if runtime.GOOS != "windows" {
		return copyResult{}, renameErr
	}

	oldRenamed, fallbackErr := windowsLockedFileFallback(tmpPath, dst)
	if fallbackErr != nil {
		return copyResult{}, fmt.Errorf("overwrite failed (file may be locked/in use): %w", renameErr)
	}
	renamed = true
	return copyResult{RenamedOld: oldRenamed}, nil
}

func removedOldNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("\nRemoved %d old versions left by earlier copies, no longer in use", n)
}

var oldSuffix = regexp.MustCompile(`^_old_[0-9a-f]{8}$`)

// RemoveUnusedOld deletes the files that windowsLockedFileFallback moved aside
// for dst in earlier copies. They cannot be deleted when they are made, because
// they are in use then. Windows itself refuses to delete those still running.
func RemoveUnusedOld(dst string) (removed int) {
	if runtime.GOOS != "windows" {
		return 0
	}
	entries, err := os.ReadDir(filepath.Dir(dst))
	if err != nil {
		return 0
	}
	ext := filepath.Ext(dst)
	base := strings.TrimSuffix(filepath.Base(dst), ext)
	for _, e := range entries {
		name, isExt := strings.CutSuffix(e.Name(), ext)
		suffix, isBase := strings.CutPrefix(name, base)
		if isExt && isBase && e.Type().IsRegular() && oldSuffix.MatchString(suffix) &&
			os.Remove(filepath.Join(filepath.Dir(dst), e.Name())) == nil {
			removed++
		}
	}
	return removed
}

// windowsLockedFileFallback handles locked destination files on Windows.
// Windows prevents overwriting running executables and loaded DLLs, but
// allows renaming them — the rename only updates the directory entry without
// touching file data or handles. This function renames the locked file aside
// with a random suffix, then moves the new file into place.
// Returns the path the old file was renamed to.
func windowsLockedFileFallback(newTmpPath, dst string) (string, error) {
	// Generate a short random suffix for the old file
	var randBytes [4]byte
	rand.Read(randBytes[:])
	suffix := hex.EncodeToString(randBytes[:])

	ext := filepath.Ext(dst)
	base := strings.TrimSuffix(dst, ext)
	oldPath := fmt.Sprintf("%s_old_%s%s", base, suffix, ext)

	// Rename the locked file aside (Windows allows rename of running executables)
	if err := os.Rename(dst, oldPath); err != nil {
		return "", err
	}

	// Now place the new file at the original path
	if err := os.Rename(newTmpPath, dst); err != nil {
		// Rollback: try to restore the original
		os.Rename(oldPath, dst)
		return "", err
	}

	return oldPath, nil
}

func Register(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{
		Name:        "copy",
		Description: `Copy a file or directory recursively with permissions. On Windows overwrite=true may move a locked executable or DLL aside.`,
	}, Handle)
}

func errorResult(msg string) (*mcp.CallToolResult, CopyOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}, CopyOutput{Result: msg}, nil
}

func formatSize(bytes int64) string {
	if bytes < 1024 {
		return fmt.Sprintf("%d B", bytes)
	}
	if bytes < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(bytes)/1024)
	}
	if bytes < 1024*1024*1024 {
		return fmt.Sprintf("%.1f MB", float64(bytes)/(1024*1024))
	}
	return fmt.Sprintf("%.1f GB", float64(bytes)/(1024*1024*1024))
}
