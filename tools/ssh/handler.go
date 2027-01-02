package ssh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	gossh "golang.org/x/crypto/ssh"
)

const (
	defaultPort       = 22
	defaultTimeoutSec = 30
	maxTimeoutSec     = 300
	dialTimeout       = 10 * time.Second
)

type SSHInput struct {
	TunnelID    string   `json:"tunnel_id,omitempty" jsonschema:"ID for tunnel_close"`
	Mode        string   `json:"mode,omitempty" jsonschema:"Tunnel mode local, remote or dynamic (SOCKS5)"`
	ListenPort  int      `json:"listen_port,omitempty" jsonschema:"Loopback port, 0 selects a free port"`
	Targets     []string `json:"targets,omitempty" jsonschema:"One host:port for local or remote, 1 to 32 allowed destinations for dynamic"`
	TTL         int      `json:"ttl_sec,omitempty" jsonschema:"Tunnel lifetime in seconds, default 1800, max 86400"`
	RemoteRoot  string   `json:"remote_root,omitempty" jsonschema:"Absolute remote working directory or @name/subpath (directory_alias); saved in returned connection_id and shared by SSH/SFTP"`
	RemoteShell string   `json:"remote_shell,omitempty" jsonschema:"SSH default shell for remote_root: posix, cmd, powershell. Default: cmd for Windows drive roots, posix otherwise"`
	// Resolved int values set by validateInput after FlexInt conversion.
	// Not exported in JSON; used internally after validation.
	PortInt       int `json:"-"`
	TimeoutSecInt int `json:"-"`
	JumpPortInt   int `json:"-"`

	Host             string      `json:"host,omitempty" jsonschema:"SSH hostname or IP for direct connections. Omit with connection_profile or connection_id."`
	Port             interface{} `json:"port,omitempty" jsonschema:"SSH port number. Default: 22"`
	User             string      `json:"user,omitempty" jsonschema:"SSH username for direct connections. Omit with connection_profile or connection_id."`
	Password         string      `json:"password,omitempty" jsonschema:"Password for authentication"`
	KeyFile          string      `json:"key_file,omitempty" jsonschema:"Path to SSH private key file (e.g. ~/.ssh/id_rsa)"`
	Passphrase       string      `json:"passphrase,omitempty" jsonschema:"Passphrase for encrypted private key"`
	UseAgent         interface{} `json:"use_agent,omitempty" jsonschema:"SSH agent (default true without other authentication)"`
	Command          string      `json:"command,omitempty" jsonschema:"Command to execute on the remote server"`
	PowerShellScript string      `json:"powershell_script,omitempty" jsonschema:"Windows PowerShell script text (UTF-8, max 4 MiB), mutually exclusive with command. Uploaded through SSH stdin and deleted after execution; avoids Windows command-line length limits"`
	Operation        string      `json:"operation,omitempty" jsonschema:"execute (default), start, status, wait, tail, cancel, tunnel_open, tunnel_list or tunnel_close"`
	Background       bool        `json:"background,omitempty" jsonschema:"Start a background SSH job and return job_id immediately. Alias for operation=start"`
	JobID            string      `json:"job_id,omitempty" jsonschema:"Background SSH job ID for status, wait, tail, or cancel"`
	WaitSec          int         `json:"wait_sec,omitempty" jsonschema:"For operation=wait: seconds to block (default 30, max 300)"`
	TailLines        int         `json:"tail_lines,omitempty" jsonschema:"Lines returned by operation=tail. Default: 50, Max: 1000"`
	Disconnect       interface{} `json:"disconnect,omitempty" jsonschema:"Close this MCP session's pooled SSH connection for the target (no command needed) (default false)"`
	HostKeyCheck     string      `json:"host_key_check,omitempty" jsonschema:"Host key verification: strict (requires known_hosts), tofu (trust on first use, default), none (insecure)"`
	TimeoutSec       interface{} `json:"timeout_sec,omitempty" jsonschema:"Command timeout in seconds (default 30) or tunnel opening limit. Max 300."`
	MaxOutputChars   int         `json:"max_output_chars,omitempty" jsonschema:"Maximum combined stdout/stderr bytes retained. Default: 32768, Max: 131072. Head and tail are preserved"`
	OutputMode       string      `json:"output_mode,omitempty" jsonschema:"Retained portion for large output: head_tail (default), head, or tail"`

	// Proxy Jump — connect through a bastion/jump host (like ssh -J).
	// Useful for reaching IPv6-only servers via an IPv4 bastion, or accessing
	// hosts in private networks.
	JumpHost       string      `json:"jump_host,omitempty" jsonschema:"Jump/bastion host for ProxyJump (hostname or IP). When set, connects through this host to reach the target"`
	JumpPort       interface{} `json:"jump_port,omitempty" jsonschema:"Jump host SSH port. Default: 22"`
	JumpUser       string      `json:"jump_user,omitempty" jsonschema:"Jump host username. Default: same as user"`
	JumpPassword   string      `json:"jump_password,omitempty" jsonschema:"Jump host password. Default: same as password"`
	JumpKeyFile    string      `json:"jump_key_file,omitempty" jsonschema:"Jump host SSH private key file. Default: same as key_file"`
	JumpPassphrase string      `json:"jump_passphrase,omitempty" jsonschema:"Jump host key passphrase. Default: same as passphrase"`

	ConnectionProfile string      `json:"connection_profile,omitempty" jsonschema:"Profile name from profile_search. Required for tunnel_open with strict or tofu host verification."`
	ConnectionID      string      `json:"connection_id,omitempty" jsonschema:"Opaque session-local connection handle returned by an earlier SSH/SFTP call"`
	Quiet             bool        `json:"quiet,omitempty" jsonschema:"Suppress connection/session banners (default false)"`
	EchoCommand       interface{} `json:"echo_command,omitempty" jsonschema:"Echo the original remote command in normal output (default false)"`
	ResultOnly        bool        `json:"result_only,omitempty" jsonschema:"Return only compact stdout, stderr, and exit_code JSON (default false)"`

	ResolvedConnectionID string `json:"-"`
	requestSession       *mcp.ServerSession
	vaultName            string
	vaultFingerprint     [32]byte
	privateKey           string
	jumpPrivateKey       string
}

type SSHOutput struct {
	Result         string `json:"result"`
	Stdout         string `json:"stdout,omitempty"`
	Stderr         string `json:"stderr,omitempty"`
	ExitCode       int    `json:"exit_code"`
	Truncated      bool   `json:"truncated"`
	StdoutBytes    int64  `json:"stdout_bytes,omitempty"`
	StderrBytes    int64  `json:"stderr_bytes,omitempty"`
	JobID          string `json:"job_id,omitempty"`
	Status         string `json:"status,omitempty"`
	ConnectionID   string `json:"connection_id,omitempty"`
	CleanupWarning string `json:"cleanup_warning,omitempty"`
}

func Handle(ctx context.Context, req *mcp.CallToolRequest, input SSHInput) (*mcp.CallToolResult, SSHOutput, error) {
	ctx = common.WithToolRequest(ctx, req)
	op := strings.ToLower(strings.TrimSpace(input.Operation))
	if op == "" {
		if input.Background {
			op = "start"
		} else {
			op = "execute"
		}
	}
	if strings.HasPrefix(op, "tunnel_") {
		return tunnelOperation(ctx, op, input)
	}
	if op == "status" || op == "tail" || op == "cancel" || op == "wait" {
		return handleJobOperation(ctx, op, input)
	}
	if op != "execute" && op != "start" {
		return errorResult("operation must be execute, start, status, wait, tail, or cancel")
	}
	// 1. Resolve a local profile or reusable session-local connection handle.
	connectionID, err := ResolveConnectionForRequest(ctx, req, &input)
	if err != nil {
		return errorResult(err.Error())
	}
	// 2. Validate input
	if err := validateInput(&input); err != nil {
		return errorResult(err.Error())
	}

	originalCommand := input.Command
	preparedCommand, plan, err := prepareSSHExecution(input)
	if err != nil {
		return errorResult(err.Error())
	}

	// SSRF policy: cloud metadata always blocked. Private IPs allowed by default
	// (configurable via set_config allow_ssh_private).
	resolvedIP, ssrfErr := common.CheckHostSSRF(ctx, input.Host, common.GetAllowSSHPrivate(), "ssh")
	if ssrfErr != nil {
		return errorResult(ssrfErr.Error())
	}
	// Also check jump host — prevents SSRF via ProxyJump to cloud metadata
	jumpResolvedIP := ""
	if input.JumpHost != "" {
		var jumpErr error
		jumpResolvedIP, jumpErr = common.CheckHostSSRF(ctx, input.JumpHost, common.GetAllowSSHPrivate(), "ssh")
		if jumpErr != nil {
			return errorResult(fmt.Sprintf("jump_host: %s", jumpErr.Error()))
		}
	}

	key := sessionKey(input)

	// 2. Handle disconnect
	if common.FlexBool(input.Disconnect) {
		removed := pool.remove(key)
		var msg string
		if removed {
			msg = fmt.Sprintf("SSH session closed: %s@%s:%d", input.User, input.Host, input.PortInt)
		} else {
			msg = fmt.Sprintf("No active session for %s@%s:%d", input.User, input.Host, input.PortInt)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		}, SSHOutput{Result: msg, ConnectionID: connectionID}, nil
	}

	// 3. Command is required for non-disconnect calls
	if input.Command == "" && plan == nil {
		return errorResult("command or powershell_script is required (use disconnect=true to close session)")
	}

	// 4. Get or create SSH connection
	// Use resolved IP for dialing to prevent DNS rebinding attacks —
	// the hostname was already verified by CheckHostSSRF above.
	client, isNew, err := pool.getOrCreate(input.requestSession, key, func() (*dialResult, error) {
		return dial(ctx, input, resolvedIP, jumpResolvedIP)
	})
	if err != nil {
		return errorResult(fmt.Sprintf("SSH connection failed: %s", sanitizeError(err, input)))
	}
	// Held for the whole call so an idle timeout cannot close the connection
	// while preparation or a command is still using it.
	release := HoldClient(client)
	defer release()
	timeout := time.Duration(input.TimeoutSecInt) * time.Second
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := preparedCommand
	var staged *stagedPowerShell
	if plan != nil {
		staged, err = stagePowerShell(execCtx, client, plan)
		if err != nil {
			return errorResult(fmt.Sprintf("PowerShell preparation failed: %s", sanitizeError(err, input)))
		}
		command = staged.command
	}
	if op == "start" {
		if err := execCtx.Err(); err != nil {
			warning := ""
			if staged != nil {
				warning = cleanupStagedPowerShell(client, staged.remotePath, staged.executable)
			}
			return errorResult(fmt.Sprintf("SSH job preparation failed: %s%s", err, warningSuffix(warning)))
		}
		job, err := startSSHJobPreparedForContext(ctx, client, command, input.MaxOutputChars, input.OutputMode, staged)
		if err != nil {
			warning := ""
			if staged != nil {
				warning = cleanupStagedPowerShell(client, staged.remotePath, staged.executable)
			}
			return errorResult(fmt.Sprintf("failed to start SSH job: %s%s", sanitizeError(err, input), warningSuffix(warning)))
		}
		msg := fmt.Sprintf("SSH background job started.\njob_id: %s\nstatus: running\nNext: operation=wait|status|tail|cancel with this job_id.", job.ID())
		if !input.Quiet && !input.ResultOnly {
			msg = fmt.Sprintf("connection_id: %s\n%s", connectionID, msg)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}}, SSHOutput{Result: msg, JobID: job.ID(), Status: "running", ConnectionID: connectionID}, nil
	}

	// 5. Execute command with the remaining preparation/execution timeout.
	result, err := executeCommand(execCtx, client, command, input.MaxOutputChars, input.OutputMode)
	cleanupWarning := finishStagedPowerShell(client, staged, err)
	if err != nil {
		// If connection is broken, remove from pool
		if isConnectionError(err) {
			pool.removeIfClient(key, client)
		}
		toolResult, output, handleErr := errorResult(fmt.Sprintf("command execution failed: %s%s", sanitizeError(err, input), warningSuffix(cleanupWarning)))
		output.CleanupWarning = cleanupWarning
		return toolResult, output, handleErr
	}

	// 6. Format output
	truncated := result.StdoutTruncated || result.StderrTruncated
	if input.ResultOnly {
		compact, marshalErr := json.Marshal(struct {
			Stdout         string `json:"stdout"`
			Stderr         string `json:"stderr"`
			ExitCode       int    `json:"exit_code"`
			ConnectionID   string `json:"connection_id,omitempty"`
			CleanupWarning string `json:"cleanup_warning,omitempty"`
		}{result.Stdout, result.Stderr, result.ExitCode, connectionID, cleanupWarning})
		if marshalErr != nil {
			return errorResult(fmt.Sprintf("cannot encode SSH result: %v", marshalErr))
		}
		output := string(compact)
		return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: output}}, IsError: result.ExitCode != 0,
			}, SSHOutput{
				Result: output, Stdout: result.Stdout, Stderr: result.Stderr, ExitCode: result.ExitCode,
				Truncated: truncated, StdoutBytes: result.StdoutBytes, StderrBytes: result.StderrBytes,
				ConnectionID: connectionID, CleanupWarning: cleanupWarning,
			}, nil
	}
	var sb strings.Builder
	if !input.Quiet {
		sb.WriteString(fmt.Sprintf("=== SSH: %s@%s:%d ===\n", input.User, input.Host, input.PortInt))
		if input.JumpHost != "" {
			sb.WriteString(fmt.Sprintf("[via jump host: %s@%s:%d]\n", input.JumpUser, input.JumpHost, input.JumpPortInt))
		}
		if isNew {
			sb.WriteString("[New session established]\n")
		} else {
			sb.WriteString("[Reusing existing session]\n")
		}
		sb.WriteString(fmt.Sprintf("[connection_id: %s]\n", connectionID))
		if common.FlexBool(input.EchoCommand) {
			displayCommand, _ := common.TruncateRunes(originalCommand, 500, "… [command abbreviated]")
			if input.PowerShellScript != "" {
				displayCommand = "[PowerShell script via temporary file]"
			}
			sb.WriteString(fmt.Sprintf("$ %s\n\n", displayCommand))
		}
	}

	if result.Stdout != "" {
		sb.WriteString(result.Stdout)
		if !strings.HasSuffix(result.Stdout, "\n") {
			sb.WriteString("\n")
		}
	}
	if result.Stderr != "" {
		sb.WriteString("\n[STDERR]\n")
		sb.WriteString(result.Stderr)
		if !strings.HasSuffix(result.Stderr, "\n") {
			sb.WriteString("\n")
		}
	}
	if result.ExitCode != 0 {
		sb.WriteString(fmt.Sprintf("\n[Exit code: %d]", result.ExitCode))
	}
	if truncated {
		sb.WriteString(fmt.Sprintf("\n[output truncated: stdout_bytes=%d; stderr_bytes=%d; retained_bytes=%d; output_mode=%s]", result.StdoutBytes, result.StderrBytes, input.MaxOutputChars, input.OutputMode))
	}

	if cleanupWarning != "" {
		sb.WriteString("\n[cleanup_warning: " + cleanupWarning + "]")
	}
	output := sb.String()
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: output}},
		IsError: result.ExitCode != 0,
	}, SSHOutput{Result: output, Stdout: result.Stdout, Stderr: result.Stderr, ExitCode: result.ExitCode, Truncated: truncated, StdoutBytes: result.StdoutBytes, StderrBytes: result.StderrBytes, ConnectionID: connectionID, CleanupWarning: cleanupWarning}, nil
}

func handleJobOperation(ctx context.Context, op string, input SSHInput) (*mcp.CallToolResult, SSHOutput, error) {
	tailOnly := input.TailLines != 0
	if input.TailLines == 0 {
		input.TailLines = 50
	}
	if input.TailLines < 1 || input.TailLines > 1000 {
		return errorResult("tail_lines must be between 1 and 1000")
	}
	// Shared with toolbox operation=job; ssh jobs render via renderSSHJob.
	res := common.HandleJobOperation(ctx, op, input.JobID, input.WaitSec, common.JobRenderOptions{TailLines: input.TailLines, TailOnly: tailOnly && op != "tail"})
	out := SSHOutput{Result: textOf(res)}
	if job, ok := common.GetJobForContext(ctx, input.JobID); ok {
		s := job.Snapshot()
		out.JobID, out.Status, out.ExitCode, out.CleanupWarning = s.ID, s.Status, s.ExitCode, s.Note
		out.Truncated = s.StdoutTruncated || s.StderrTruncated
		out.StdoutBytes, out.StderrBytes = s.StdoutBytes, s.StderrBytes
	}
	return res, out, nil
}

func textOf(r *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(t.Text)
		}
	}
	return sb.String()
}

func Register(server *mcp.Server) {
	common.SafeAddYieldingTool(server, &mcp.Tool{
		Name:        "ssh",
		Description: `Run commands or manage local, reverse and SOCKS5 tunnels. See tools/ssh. Reuse connection_id for commands. remote_root persists with that ID for SSH/SFTP. Windows CMD with remote_root requires PowerShell. For long commands use start, then wait/status/tail/cancel with job_id.`,
	}, Handle)
}

// dial establishes a new SSH connection, optionally through a jump host.
// resolvedIP/jumpResolvedIP are pre-resolved addresses from SSRF checks —
// using them prevents DNS rebinding between check and connect.
// Returns a dialResult containing the client and any agent connection that
// must be closed when the session is removed from the pool.
func dial(parent context.Context, input SSHInput, resolvedIP, jumpResolvedIP string) (*dialResult, error) {
	timeout := dialTimeout
	if input.TimeoutSecInt > 0 {
		timeout = min(timeout, time.Duration(input.TimeoutSecInt)*time.Second)
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	auth, err := buildAuthMethods(input)
	if err != nil {
		return nil, err
	}

	hostKeyAddr := formatAddr(input.Host, input.PortInt)
	hostKeyCallback, algorithms, err := buildHostKeyCallback(input.HostKeyCheck, hostKeyAddr)
	if err != nil {
		if auth.agentConn != nil {
			auth.agentConn.Close()
		}
		return nil, err
	}

	config := &gossh.ClientConfig{
		User:              input.User,
		Auth:              auth.methods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: algorithms,
		Timeout:           dialTimeout,
	}

	// Use resolved IP for actual connection to prevent DNS rebinding.
	// Fall back to hostname if no resolved IP.
	dialHost := input.Host
	if resolvedIP != "" {
		dialHost = resolvedIP
	}
	targetAddr := formatAddr(dialHost, input.PortInt)

	// Direct connection (no jump host)
	if input.JumpHost == "" {
		client, err := dialSSH(ctx, targetAddr, hostKeyAddr, config)
		if err != nil {
			if auth.agentConn != nil {
				auth.agentConn.Close()
			}
			return nil, err
		}
		return &dialResult{client: client, agentConn: auth.agentConn}, nil
	}

	// ProxyJump: connect through jump host
	jumpClient, jumpAgentConn, err := dialJumpHost(ctx, input, jumpResolvedIP)
	if err != nil {
		if auth.agentConn != nil {
			auth.agentConn.Close()
		}
		return nil, fmt.Errorf("jump host connection failed: %w", err)
	}

	// Open a TCP tunnel through the jump host to the target
	tunnelConn, err := jumpClient.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		jumpClient.Close()
		if jumpAgentConn != nil {
			jumpAgentConn.Close()
		}
		if auth.agentConn != nil {
			auth.agentConn.Close()
		}
		return nil, fmt.Errorf("failed to tunnel through jump host to %s: %w", targetAddr, err)
	}

	// Establish SSH over the tunnel
	// Closing an SSH channel alone can leave a read waiting for the jump server.
	stopJump := context.AfterFunc(ctx, func() { jumpClient.Close() })
	client, err := handshakeSSH(ctx, tunnelConn, hostKeyAddr, config)
	if !stopJump() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		tunnelConn.Close()
		jumpClient.Close()
		if jumpAgentConn != nil {
			jumpAgentConn.Close()
		}
		if auth.agentConn != nil {
			auth.agentConn.Close()
		}
		return nil, fmt.Errorf("SSH handshake through tunnel failed: %w", err)
	}

	// Wrap the jump client so it is closed when the session is removed.
	// We use a jumpCloser that closes both the final client's underlying
	// jump connection and any agent sockets.
	return &dialResult{
		client:    client,
		agentConn: auth.agentConn,
		jumpCleanup: func() {
			jumpClient.Close()
			if jumpAgentConn != nil {
				jumpAgentConn.Close()
			}
		},
	}, nil
}

// dialSSH connects to addr and verifies the host key against the address in hostKeyAddr.
// Keeping them separate preserves DNS-rebinding protection while known_hosts
// still records the requested hostname instead of the resolved IP.
func dialSSH(ctx context.Context, addr, hostKeyAddr string, cfg *gossh.ClientConfig) (*gossh.Client, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return handshakeSSH(ctx, raw, hostKeyAddr, cfg)
}

func handshakeSSH(ctx context.Context, raw net.Conn, hostKeyAddr string, cfg *gossh.ClientConfig) (*gossh.Client, error) {
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	conn, chans, reqs, err := gossh.NewClientConn(raw, hostKeyAddr, cfg)
	if !stop() || ctx.Err() != nil {
		raw.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return gossh.NewClient(conn, chans, reqs), nil
}

// dialJumpHost establishes an SSH connection to the jump/bastion host.
// jumpResolvedIP is the pre-resolved address from SSRF check.
func dialJumpHost(ctx context.Context, input SSHInput, jumpResolvedIP string) (*gossh.Client, net.Conn, error) {
	jumpInput := SSHInput{
		Host:       input.JumpHost,
		PortInt:    input.JumpPortInt,
		User:       input.JumpUser,
		Password:   input.JumpPassword,
		KeyFile:    input.JumpKeyFile,
		Passphrase: input.JumpPassphrase,
		UseAgent:   input.UseAgent,
		privateKey: input.jumpPrivateKey,
	}

	jumpAuth, err := buildAuthMethods(jumpInput)
	if err != nil {
		return nil, nil, err
	}

	jumpHostKeyAddr := formatAddr(input.JumpHost, input.JumpPortInt)
	jumpHostKeyCb, algorithms, err := buildHostKeyCallback(input.HostKeyCheck, jumpHostKeyAddr)
	if err != nil {
		if jumpAuth.agentConn != nil {
			jumpAuth.agentConn.Close()
		}
		return nil, nil, err
	}

	jumpConfig := &gossh.ClientConfig{
		User:              input.JumpUser,
		Auth:              jumpAuth.methods,
		HostKeyCallback:   jumpHostKeyCb,
		HostKeyAlgorithms: algorithms,
		Timeout:           dialTimeout,
	}

	// Use resolved IP for jump host to prevent DNS rebinding
	jumpDialHost := input.JumpHost
	if jumpResolvedIP != "" {
		jumpDialHost = jumpResolvedIP
	}
	jumpAddr := formatAddr(jumpDialHost, input.JumpPortInt)
	client, err := dialSSH(ctx, jumpAddr, jumpHostKeyAddr, jumpConfig)
	if err != nil {
		if jumpAuth.agentConn != nil {
			jumpAuth.agentConn.Close()
		}
		return nil, nil, err
	}

	return client, jumpAuth.agentConn, nil
}

// formatAddr formats a host:port address string, handling IPv6 bracket notation.
func formatAddr(host string, port int) string {
	// IPv6 addresses need brackets: [::1]:22
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// validateInput checks and normalizes input fields.
func validateInput(input *SSHInput) error {
	// Host
	input.Host = strings.TrimSpace(input.Host)
	if input.Host == "" {
		return fmt.Errorf("host is required")
	}
	if containsUnsafe(input.Host) {
		return fmt.Errorf("invalid characters in host")
	}

	// User
	input.User = strings.TrimSpace(input.User)
	if input.User == "" {
		return fmt.Errorf("user is required")
	}
	if containsUnsafe(input.User) {
		return fmt.Errorf("invalid characters in user")
	}

	// Port
	port, ok := common.FlexInt(input.Port)
	if !ok {
		return fmt.Errorf("port must be an integer")
	}
	if port == 0 {
		port = defaultPort
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port: must be 1-65535")
	}
	input.PortInt = port

	// Timeout
	timeoutSec, ok := common.FlexInt(input.TimeoutSec)
	if !ok {
		return fmt.Errorf("timeout_sec must be an integer")
	}
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSec
	}
	if timeoutSec > maxTimeoutSec {
		return fmt.Errorf("timeout_sec exceeds maximum (%d)", maxTimeoutSec)
	}
	input.TimeoutSecInt = timeoutSec
	if input.MaxOutputChars == 0 {
		input.MaxOutputChars = common.DefaultOutputChars
	}
	if input.MaxOutputChars < 1024 || input.MaxOutputChars > common.HardOutputChars {
		return fmt.Errorf("max_output_chars must be between 1024 and %d", common.HardOutputChars)
	}
	input.OutputMode = strings.ToLower(strings.TrimSpace(input.OutputMode))
	if input.OutputMode == "" {
		input.OutputMode = "head_tail"
	}
	if input.OutputMode != "head_tail" && input.OutputMode != "head" && input.OutputMode != "tail" {
		return fmt.Errorf("output_mode must be head_tail, head, or tail")
	}

	// Host key check
	input.HostKeyCheck = strings.ToLower(strings.TrimSpace(input.HostKeyCheck))
	if input.HostKeyCheck == "" {
		input.HostKeyCheck = "tofu"
	}
	if input.HostKeyCheck != "strict" && input.HostKeyCheck != "tofu" && input.HostKeyCheck != "none" {
		return fmt.Errorf("invalid host_key_check: must be strict, tofu, or none")
	}

	// Expand ~ in key_file
	if input.KeyFile != "" {
		input.KeyFile = strings.TrimSpace(input.KeyFile)
		input.KeyFile = expandTilde(input.KeyFile)
	}

	// Jump host validation
	if input.JumpHost != "" {
		input.JumpHost = strings.TrimSpace(input.JumpHost)
		if containsUnsafe(input.JumpHost) {
			return fmt.Errorf("invalid characters in jump_host")
		}
		jumpPort, ok := common.FlexInt(input.JumpPort)
		if !ok {
			return fmt.Errorf("jump_port must be an integer")
		}
		if jumpPort == 0 {
			jumpPort = defaultPort
		}
		if jumpPort < 1 || jumpPort > 65535 {
			return fmt.Errorf("invalid jump_port: must be 1-65535")
		}
		input.JumpPortInt = jumpPort
		if input.JumpUser == "" {
			input.JumpUser = input.User
		}
		if containsUnsafe(input.JumpUser) {
			return fmt.Errorf("invalid characters in jump_user")
		}
		// Keep independently configured vault jump credentials separate.
		vaultFallback := input.vaultName != "" && input.JumpPassword == "" && input.jumpPrivateKey == ""
		if input.JumpPassword == "" && (input.vaultName == "" || vaultFallback) {
			input.JumpPassword = input.Password
		}
		if vaultFallback {
			input.jumpPrivateKey, input.JumpPassphrase = input.privateKey, input.Passphrase
		}
		if input.JumpKeyFile == "" {
			input.JumpKeyFile = input.KeyFile
		} else {
			input.JumpKeyFile = strings.TrimSpace(input.JumpKeyFile)
			input.JumpKeyFile = expandTilde(input.JumpKeyFile)
		}
		if input.JumpPassphrase == "" && input.vaultName == "" {
			input.JumpPassphrase = input.Passphrase
		}
	}

	return nil
}

// expandTilde expands ~/path to the user's home directory.
func expandTilde(path string) string {
	if path == "~" {
		// Bare "~" — return home directory directly.
		// Must be handled separately: path[2:] would panic on a 1-char string.
		home, err := os.UserHomeDir()
		if err == nil {
			return home
		}
	} else if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// containsUnsafe checks for characters that shouldn't appear in host/user.
func containsUnsafe(s string) bool {
	return strings.ContainsAny(s, "\x00\n\r\t;|&`$\\\"'")
}

// SanitizeError removes sensitive data (passwords, passphrases) from error messages.
// Exported for use by other packages (e.g. sftp).
func SanitizeError(err error, input SSHInput) string {
	return sanitizeError(err, input)
}

// sanitizeError removes sensitive data from error messages.
func sanitizeError(err error, input SSHInput) string {
	msg := err.Error()
	for _, secret := range []string{
		input.Password, input.Passphrase,
		input.JumpPassword, input.JumpPassphrase,
		input.privateKey, input.jumpPrivateKey,
	} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "***")
		}
	}
	return msg
}

// isConnectionError checks if the error indicates a broken connection.
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(*net.OpError); ok {
		return true
	}
	// Use errors.Is for precise EOF detection instead of broad string matching
	// that could false-positive on unrelated error messages containing "EOF".
	if errors.Is(err, io.EOF) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection refused")
}

func errorResult(msg string) (*mcp.CallToolResult, SSHOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}, SSHOutput{Result: msg}, nil
}
