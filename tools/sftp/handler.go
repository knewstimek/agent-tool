package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"agent-tool/common"
	"agent-tool/tools/ssh"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	gosftp "github.com/pkg/sftp"
)

type SFTPInput struct {
	RemoteRoot    string `json:"remote_root,omitempty" jsonschema:"Absolute path or @name/subpath. Inherited from profile or connection"`
	RemoteShell   string `json:"remote_shell,omitempty" jsonschema:"SSH default shell saved with remote_root for SSH reuse: posix, cmd, powershell"`
	localRoot     string
	localAliases  map[string]string
	remoteAliases map[string]string
	session       *mcp.ServerSession
	resolved      *ssh.SSHInput
	// SSH connection parameters (same as ssh tool, minus Command/Disconnect/TimeoutSec)
	Host         string      `json:"host,omitempty" jsonschema:"Host or IP unless using connection_profile or connection_id"`
	Port         interface{} `json:"port,omitempty" jsonschema:"SSH port number. Default: 22"`
	User         string      `json:"user,omitempty" jsonschema:"Required unless using connection_profile or connection_id"`
	Password     string      `json:"password,omitempty" jsonschema:"Password for authentication"`
	KeyFile      string      `json:"key_file,omitempty" jsonschema:"Path to SSH private key file (e.g. ~/.ssh/id_rsa)"`
	Passphrase   string      `json:"passphrase,omitempty" jsonschema:"Passphrase for encrypted private key"`
	UseAgent     interface{} `json:"use_agent,omitempty" jsonschema:"SSH agent (default true without other authentication)"`
	HostKeyCheck string      `json:"host_key_check,omitempty" jsonschema:"Host key verification: strict, tofu (default), none"`

	// Proxy Jump
	JumpHost       string      `json:"jump_host,omitempty" jsonschema:"Jump/bastion host for ProxyJump (hostname or IP)"`
	JumpPort       interface{} `json:"jump_port,omitempty" jsonschema:"Jump host SSH port. Default: 22"`
	JumpUser       string      `json:"jump_user,omitempty" jsonschema:"Jump host username. Default: same as user"`
	JumpPassword   string      `json:"jump_password,omitempty" jsonschema:"Jump host password. Default: same as password"`
	JumpKeyFile    string      `json:"jump_key_file,omitempty" jsonschema:"Jump host SSH private key file. Default: same as key_file"`
	JumpPassphrase string      `json:"jump_passphrase,omitempty" jsonschema:"Jump host key passphrase. Default: same as passphrase"`

	// SFTP operation
	Operation string `json:"operation" jsonschema:"upload, upload_many, download, upload_async, download_async, status, cancel, ls, stat, mkdir, rm, chmod, rename,required"`

	// File paths
	LocalPath  string `json:"local_path,omitempty" jsonschema:"Local file path for upload/download"`
	RemotePath string `json:"remote_path,omitempty" jsonschema:"Remote path relative to remote_root, absolute, or @name/subpath (directory_alias)"`
	// Aliases for compatibility
	Local  string `json:"local,omitempty" jsonschema:"Alias for local_path"`
	Remote string `json:"remote,omitempty" jsonschema:"Alias for remote_path"`

	// Operation-specific
	Recursive  interface{}  `json:"recursive,omitempty" jsonschema:"Recursive operation (mkdir: create parents, rm: remove directory tree) (default false)"`
	Mode       string       `json:"mode,omitempty" jsonschema:"File permission mode in octal (e.g. 0755). Used by chmod"`
	NewPath    string       `json:"new_path,omitempty" jsonschema:"New remote path (for rename operation)"`
	Overwrite  interface{}  `json:"overwrite,omitempty" jsonschema:"Overwrite existing file on upload/download (default false)"`
	TransferID string       `json:"transfer_id,omitempty" jsonschema:"Transfer ID for status/cancel operations (returned by upload_async/download_async)"`
	Uploads    []UploadItem `json:"uploads,omitempty" jsonschema:"Files for upload_many (maximum 100)"`

	ConnectionProfile string `json:"connection_profile,omitempty" jsonschema:"Named local connection; find names with profile_search. Replaces repeated host/user/key fields."`
	ConnectionID      string `json:"connection_id,omitempty" jsonschema:"Opaque session-local connection handle returned by an earlier SSH/SFTP call"`
	Quiet             bool   `json:"quiet,omitempty" jsonschema:"Suppress connection/session banners (default false)"`
	ResultOnly        bool   `json:"result_only,omitempty" jsonschema:"Return only the operation result without connection banners (default false)"`
}

type UploadItem struct {
	LocalPath  string `json:"local_path" jsonschema:"Local file path,required"`
	RemotePath string `json:"remote_path" jsonschema:"Remote destination path,required"`
	Overwrite  *bool  `json:"overwrite,omitempty" jsonschema:"Override request-level overwrite"`
}

type SFTPOutput struct {
	Result       string `json:"result"`
	ConnectionID string `json:"connection_id,omitempty"`
	Uploaded     int    `json:"uploaded,omitempty"`
}

var validOperations = map[string]bool{
	"upload": true, "download": true, "ls": true, "stat": true,
	"mkdir": true, "rm": true, "chmod": true, "rename": true,
	"upload_async": true, "download_async": true, "status": true, "cancel": true,
	"upload_many": true,
}

func Handle(ctx context.Context, req *mcp.CallToolRequest, input SFTPInput) (*mcp.CallToolResult, SFTPOutput, error) {
	ctx = common.WithToolRequest(ctx, req)
	input.session = common.ToolSession(ctx)
	// Merge local/remote aliases
	if input.LocalPath == "" && input.Local != "" {
		input.LocalPath = input.Local
	}
	if input.RemotePath == "" && input.Remote != "" {
		input.RemotePath = input.Remote
	}

	// Validate operation
	op := strings.ToLower(strings.TrimSpace(input.Operation))
	if !validOperations[op] {
		return errorResult("invalid operation: must be upload, upload_many, download, upload_async, download_async, status, cancel, ls, stat, mkdir, rm, chmod, or rename")
	}
	input.Operation = op

	// Status and cancel operate on an existing transfer and need no connection.
	if op == "status" {
		result, err := opStatus(ctx, req, input)
		if err != nil {
			return errorResult(fmt.Sprintf("status failed: %v", err))
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, SFTPOutput{Result: result}, nil
	}
	if op == "cancel" {
		result, err := opCancel(input)
		if err != nil {
			return errorResult(fmt.Sprintf("cancel failed: %v", err))
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, SFTPOutput{Result: result}, nil
	}

	sshInput := toSSHInput(input)
	connectionID, err := ssh.ResolveConnectionForRequest(ctx, req, &sshInput)
	if err != nil {
		return errorResult(err.Error())
	}
	applyResolvedConnection(&input, sshInput)
	input.localRoot = common.RequestWorkspace(ctx, req)
	input.localAliases = common.DirectoryAliasMap(ctx, req, common.LocalAliasScope(ctx, req))
	input.remoteAliases = common.DirectoryAliasMap(ctx, req, ssh.ConnectionAliasScope(sshInput))
	if err := input.resolveRemotePaths(); err != nil {
		return errorResult(err.Error())
	}

	// SSRF policy: cloud metadata is always blocked. Private addresses are
	// allowed only by policy, and trusted local profiles warn once per session.
	_, ssrfWarning, ssrfErr := common.CheckHostSSRF(ctx, input.Host, common.GetAllowSSHPrivate(), "ssh")
	if ssrfErr != nil {
		return errorResult(ssrfErr.Error())
	}
	if input.JumpHost != "" {
		_, jumpWarning, jumpErr := common.CheckHostSSRF(ctx, input.JumpHost, common.GetAllowSSHPrivate(), "ssh")
		if jumpErr != nil {
			return errorResult(fmt.Sprintf("jump_host: %s", jumpErr.Error()))
		}
		if ssrfWarning == "" {
			ssrfWarning = jumpWarning
		}
	}

	portInt, ok := common.FlexInt(input.Port)
	if !ok {
		return errorResult("port must be an integer")
	}
	if portInt == 0 {
		portInt = 22
	}

	if (op == "upload" || op == "download" || op == "upload_async" || op == "download_async") && input.LocalPath != "" {
		resolvedLocal, err := common.ResolveRequestPath(ctx, req, input.LocalPath)
		if err != nil {
			return errorResult(fmt.Sprintf("cannot resolve local_path: %v", err))
		}
		input.LocalPath = resolvedLocal
	}
	if op == "upload_many" {
		if len(input.Uploads) == 0 || len(input.Uploads) > maxUploadManyItems {
			return errorResult(fmt.Sprintf("uploads must contain between 1 and %d items", maxUploadManyItems))
		}
		for i := range input.Uploads {
			resolvedLocal, err := common.ResolveRequestPath(ctx, req, input.Uploads[i].LocalPath)
			if err != nil {
				return errorResult(fmt.Sprintf("uploads[%d].local_path: %v", i, err))
			}
			input.Uploads[i].LocalPath = resolvedLocal
		}
	}

	// Async operations don't need SFTP client upfront
	switch op {
	case "upload_async":
		id, err := startAsyncUpload(input)
		if err != nil {
			return errorResult(fmt.Sprintf("upload_async failed: %v", err))
		}
		msg := fmt.Sprintf("Upload started in background.\nTransfer ID: %s\nLocal: %s\nRemote: %s\n\nUse operation=status with transfer_id=%q to check progress.\nUse operation=cancel with transfer_id=%q to cancel.", id, input.displayLocal(), input.displayRemote(input.RemotePath), id, id)
		if !input.Quiet && !input.ResultOnly {
			msg = fmt.Sprintf("connection_id: %s\n%s", connectionID, msg)
		}
		if ssrfWarning != "" {
			msg = ssrfWarning + "\n\n" + msg
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		}, SFTPOutput{Result: msg, ConnectionID: connectionID}, nil

	case "download_async":
		id, err := startAsyncDownload(ctx, input)
		if err != nil {
			return errorResult(fmt.Sprintf("download_async failed: %v", err))
		}
		msg := fmt.Sprintf("Download started in background.\nTransfer ID: %s\nRemote: %s\nLocal: %s\n\nUse operation=status with transfer_id=%q to check progress.\nUse operation=cancel with transfer_id=%q to cancel.", id, input.displayRemote(input.RemotePath), input.displayLocal(), id, id)
		if !input.Quiet && !input.ResultOnly {
			msg = fmt.Sprintf("connection_id: %s\n%s", connectionID, msg)
		}
		if ssrfWarning != "" {
			msg = ssrfWarning + "\n\n" + msg
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		}, SFTPOutput{Result: msg, ConnectionID: connectionID}, nil
	}

	// Synchronous operations need SSH + SFTP client
	sshClient, isNew, err := ssh.GetClientContext(ctx, sshInput)
	if err != nil {
		return errorResult(fmt.Sprintf("SSH connection failed: %s", ssh.SanitizeError(err, sshInput)))
	}

	// Create SFTP client
	sftpClient, err := gosftp.NewClient(sshClient)
	if err != nil {
		if isConnectionBroken(err) {
			ssh.RemoveBrokenClient(sshInput, sshClient)
		}
		return errorResult(fmt.Sprintf("SFTP subsystem failed: %v", err))
	}
	defer sftpClient.Close()

	// Dispatch operation
	var result string
	uploaded := 0
	switch op {
	case "upload":
		result, err = opUpload(sftpClient, input)
		if err == nil {
			uploaded = 1
		}
	case "upload_many":
		result, uploaded, err = opUploadMany(sftpClient, input)
	case "download":
		result, err = opDownload(sftpClient, input)
	case "ls":
		result, err = opLs(sftpClient, input)
	case "stat":
		result, err = opStat(sftpClient, input)
	case "mkdir":
		result, err = opMkdir(sftpClient, input)
	case "rm":
		result, err = opRm(sftpClient, input)
	case "chmod":
		result, err = opChmod(sftpClient, input)
	case "rename":
		result, err = opRename(sftpClient, input)
	}

	if err != nil {
		if isConnectionBroken(err) {
			ssh.RemoveBrokenClient(sshInput, sshClient)
		}
		return errorResult(fmt.Sprintf("%s failed: %v", op, err))
	}

	// Update session lastUsed
	ssh.TouchClientFor(sshInput)

	// Format output
	var sb strings.Builder
	if !input.Quiet && !input.ResultOnly {
		sb.WriteString(fmt.Sprintf("=== SFTP: %s@%s:%d [%s] ===\n", input.User, input.Host, portInt, op))
		if isNew {
			sb.WriteString("[New session established]\n")
		} else {
			sb.WriteString("[Reusing existing session]\n")
		}
		sb.WriteString(fmt.Sprintf("[connection_id: %s]\n", connectionID))
		sb.WriteString("\n")
	}
	sb.WriteString(result)

	output := sb.String()
	if warning := ssh.PrivateWarningForConnection(sshInput, ssrfWarning); warning != "" {
		output = warning + "\n\n" + output
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: output}},
	}, SFTPOutput{Result: output, ConnectionID: connectionID, Uploaded: uploaded}, nil
}

func Register(server *mcp.Server) {
	common.SafeAddYieldingTool(server, &mcp.Tool{
		Name: "sftp",
		Description: `Transfer files and manage remote paths over SSH. Shares connection_id and remote_root with ssh in this session. upload_many accepts up to 100 pairs. Async transfers return transfer_id for status/cancel in this session. Max 2 GB per file, 10000 items per recursive delete.`,
	}, Handle)
}

// toSSHInput converts SFTP connection parameters to ssh.SSHInput for pool reuse.
func toSSHInput(input SFTPInput) ssh.SSHInput {
	if input.resolved != nil {
		return *input.resolved
	}
	return ssh.WithConnectionSession(ssh.SSHInput{
		RemoteRoot:        input.RemoteRoot,
		RemoteShell:       input.RemoteShell,
		Host:              input.Host,
		Port:              input.Port,
		User:              input.User,
		Password:          input.Password,
		KeyFile:           input.KeyFile,
		Passphrase:        input.Passphrase,
		UseAgent:          input.UseAgent,
		HostKeyCheck:      input.HostKeyCheck,
		JumpHost:          input.JumpHost,
		JumpPort:          input.JumpPort,
		JumpUser:          input.JumpUser,
		JumpPassword:      input.JumpPassword,
		JumpKeyFile:       input.JumpKeyFile,
		JumpPassphrase:    input.JumpPassphrase,
		ConnectionProfile: input.ConnectionProfile,
		ConnectionID:      input.ConnectionID,
	}, input.session)
}

func applyResolvedConnection(input *SFTPInput, resolved ssh.SSHInput) {
	input.resolved = &resolved
	input.RemoteRoot = resolved.RemoteRoot
	input.RemoteShell = resolved.RemoteShell
	input.Host = resolved.Host
	input.Port = resolved.Port
	input.User = resolved.User
	input.Password = resolved.Password
	input.KeyFile = resolved.KeyFile
	input.Passphrase = resolved.Passphrase
	input.UseAgent = resolved.UseAgent
	input.HostKeyCheck = resolved.HostKeyCheck
	input.JumpHost = resolved.JumpHost
	input.JumpPort = resolved.JumpPort
	input.JumpUser = resolved.JumpUser
	input.JumpPassword = resolved.JumpPassword
	input.JumpKeyFile = resolved.JumpKeyFile
	input.JumpPassphrase = resolved.JumpPassphrase
	input.ConnectionID = resolved.ResolvedConnectionID
}

// isConnectionBroken checks if an error indicates a broken SSH connection.
func isConnectionBroken(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection refused")
}

func errorResult(msg string) (*mcp.CallToolResult, SFTPOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}, SFTPOutput{Result: msg}, nil
}
