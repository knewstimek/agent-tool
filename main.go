package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"

	"agent-tool/common"
	"agent-tool/install"
	"agent-tool/internal/vault"
	"agent-tool/tools/agentmsg"
	"agent-tool/tools/analyze"
	bashtool "agent-tool/tools/bash"
	"agent-tool/tools/calc"
	"agent-tool/tools/checksum"
	"agent-tool/tools/codegraph"
	"agent-tool/tools/config"
	"agent-tool/tools/convertenc"
	copytool "agent-tool/tools/copy"
	"agent-tool/tools/debug"
	"agent-tool/tools/delete"
	"agent-tool/tools/diff"
	"agent-tool/tools/directoryalias"
	"agent-tool/tools/download"
	edit "agent-tool/tools/edit"
	"agent-tool/tools/fileinfo"
	"agent-tool/tools/glob"
	"agent-tool/tools/grep"
	"agent-tool/tools/help"
	"agent-tool/tools/httpreq"
	"agent-tool/tools/listdir"
	"agent-tool/tools/memtool"
	"agent-tool/tools/mkdir"
	"agent-tool/tools/multiedit"
	"agent-tool/tools/multiread"
	mysqltool "agent-tool/tools/mysql"
	"agent-tool/tools/netcheck"
	"agent-tool/tools/patch"
	"agent-tool/tools/procexec"
	"agent-tool/tools/prockill"
	"agent-tool/tools/proclist"
	"agent-tool/tools/protocol"
	"agent-tool/tools/query"
	"agent-tool/tools/read"
	redistool "agent-tool/tools/redis"
	"agent-tool/tools/regexreplace"
	"agent-tool/tools/rename"
	sftptool "agent-tool/tools/sftp"
	"agent-tool/tools/sloc"
	"agent-tool/tools/ssh"
	"agent-tool/tools/sshkey"
	"agent-tool/tools/toolbox"
	"agent-tool/tools/wintool"
	"agent-tool/tools/write"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const Version = "v1.2.3"

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "vault" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		var err error
		if len(args) > 1 && args[1] == "import-ssh" {
			err = ssh.ImportLegacyProfiles(ctx, args[2:])
		} else {
			err = vault.RunCLI(ctx, args[1:])
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Decompile worker: the server re-executes itself with this hidden
	// subcommand (see analyze.DecompileWorkerArg). The parent watch is the
	// orphan guard on platforms without a kill-on-parent-exit primitive.
	if len(args) > 0 && args[0] == analyze.DecompileWorkerArg {
		go monitorParent()
		os.Exit(analyze.RunDecompileWorker(os.Stdin, os.Stdout))
	}

	// The Claude Code hooks run this directly, so the parent is the session.
	if len(args) > 0 && args[0] == agentmsg.WaitArg {
		go monitorParent()
		os.Exit(agentmsg.RunWait(args[1:], os.Stdin, os.Stderr))
	}

	// decompile-all: a binary's functions to a JSONL corpus (CLI only; a
	// whole binary takes minutes, too long for one MCP call).
	if len(args) > 0 && args[0] == analyze.DecompileAllArg {
		os.Exit(analyze.RunDecompileAll(args[1:], os.Stderr))
	}

	// version flag — print version and exit immediately
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-v") {
		fmt.Println("agent-tool " + Version)
		return
	}

	// install / uninstall / reinstall subcommands
	if len(args) > 0 && (args[0] == "install" || args[0] == "uninstall" || args[0] == "reinstall") {
		target := ""
		approveLevel := install.ApproveFull // default: mcp__agent-tool__*
		withSkills := false
		withMessages := false
		remaining := args[1:]
		for _, a := range remaining {
			switch a {
			case "--no-auto-approve":
				approveLevel = install.ApproveNone
			case "--safe-approve":
				approveLevel = install.ApproveSafe
			case "--skills":
				withSkills = true
			case "--agentmsg":
				withMessages = true
			default:
				if target == "" {
					target = a
				}
			}
		}
		var err error
		switch args[0] {
		case "install", "reinstall": // install updates in place, so both keep user options
			err = install.Run(target, approveLevel, withSkills, withMessages)
		case "uninstall":
			err = install.Uninstall(target)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	profile := strings.ToLower(strings.TrimSpace(os.Getenv("AGENT_TOOL_PROFILE")))
	if profile == "" {
		profile = "core"
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--fallback-encoding":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --fallback-encoding requires a value (e.g. EUC-KR)")
				os.Exit(1)
			}
			i++
		case "--profile":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --profile requires a preset, optionally followed by +tool names")
				os.Exit(1)
			}
			profile = strings.ToLower(strings.TrimSpace(args[i+1]))
			i++
		default:
			fmt.Fprintf(os.Stderr, "unknown command or flag: %s\n", args[i])
			fmt.Fprintln(os.Stderr, "usage: agent-tool [--profile PRESET[+TOOL...]] [--fallback-encoding ENC]")
			os.Exit(1)
		}
	}

	// fallback-encoding configuration (priority: CLI > env var > default)
	// 1. Read from environment variable
	if envEnc := os.Getenv("AGENT_TOOL_FALLBACK_ENCODING"); envEnc != "" {
		if normalized := config.NormalizeAndValidate(envEnc); normalized != "" {
			common.SetFallbackEncoding(normalized)
		} else {
			common.SetFallbackEncoding(strings.ToUpper(strings.TrimSpace(envEnc)))
		}
	}
	// 2. CLI option (takes priority over env var)
	for i, arg := range args {
		if arg == "--fallback-encoding" && i+1 < len(args) {
			enc := args[i+1]
			normalized := config.NormalizeAndValidate(enc)
			if normalized == "" {
				fmt.Fprintf(os.Stderr, "warning: unknown encoding %q, using as-is. Supported: UTF-8, EUC-KR, Shift_JIS, ISO-8859-1, etc.\n", enc)
				common.SetFallbackEncoding(strings.ToUpper(strings.TrimSpace(enc)))
			} else {
				common.SetFallbackEncoding(normalized)
			}
		}
	}

	// Start MCP server
	server := mcp.NewServer(
		&mcp.Implementation{
			Name:    "agent-tool",
			Version: Version,
		},
		&mcp.ServerOptions{
			Instructions: `Encoding-aware file, system, remote, data, and analysis tools. File operations preserve detected encoding/line endings and honor .editorconfig.

The default core profile exposes calc and common file/search tools. core-lite exposes only read, write, edit, grep, calc, and toolbox. For other tools, call toolbox describe with compact=true and tool_operation when available, then toolbox call; reuse schema_handle. Large outputs are bounded and pageable. Relative paths use MCP roots.

Groups: core, file, coding, system, remote, data, analysis, windows. Use agent_tool_help (through toolbox in core-lite) for detailed guidance.`,
		},
	)

	specs := toolSpecs(server)
	toolManager := toolbox.NewManager(server, specs, Version)
	if err := toolManager.EnableProfile(profile); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	toolManager.RegisterTool()

	// Monitor parent process -- exit if parent dies to prevent orphan processes.
	// When the parent (IDE/CLI) is killed, stdin pipe may not close properly
	// (especially on Windows), leaving this process alive consuming memory.
	go monitorParent()

	// Sessions still ran the old versions when an update moved them aside, and
	// the next update may be far off. A later session is the first chance.
	if exe, err := os.Executable(); err == nil {
		go copytool.RemoveUnusedOld(exe)
	}

	// Neither watchdog fires when the client is alive but finished with us: a
	// "cmd /c agent-tool" wrapper waits for us while we wait for it, and the
	// client above them holds the pipe open, so no EOF and no parent death ever
	// arrive. Exiting on that guess would kill a session that merely paused, so
	// the server gives its memory back instead.
	common.StartIdleMemoryRelease(common.IdleReleaseAfter)

	// The SDK's default limit ends the whole session on one large write or edit.
	if err := server.Run(context.Background(), &mcp.StdioTransport{MaxLineLength: -1}); err != nil {
		log.Fatal(err)
	}
}

// toolSpecs lists every tool with its profile group. It is separate from
// main so a test can register the same set and hold the descriptions agents
// pay for on every session to a budget.
func toolSpecs(server *mcp.Server) []toolbox.Spec {
	return []toolbox.Spec{
		{Name: "calc", Group: "core", Register: func() { calc.Register(server) }},
		{Name: "edit", Group: "core", Register: func() { edit.Register(server) }},
		{Name: "multiedit", Group: "core", Register: func() { multiedit.Register(server) }},
		{Name: "read", Group: "core", Register: func() { read.Register(server) }},
		{Name: "write", Group: "core", Register: func() { write.Register(server) }},
		{Name: "grep", Group: "core", Register: func() { grep.Register(server) }},
		{Name: "glob", Group: "core", Register: func() { glob.Register(server) }},
		{Name: "listdir", Group: "core", Register: func() { listdir.Register(server) }},
		{Name: "set_config", Group: "file", Register: func() { config.Register(server) }},
			{Name: "directory_alias", Group: "file", Hint: "session directory aliases for local paths and SSH/SFTP targets", Register: func() { directoryalias.Register(server) }},
		{Name: "checksum", Group: "file", Register: func() { checksum.Register(server) }},
		{Name: "file_info", Group: "file", Register: func() { fileinfo.Register(server) }},
		{Name: "diff", Group: "file", Register: func() { diff.Register(server) }},
		{Name: "patch", Group: "core", Register: func() { patch.Register(server) }},
		{Name: "delete", Group: "file", Register: func() { delete.Register(server) }},
		{Name: "rename", Group: "file", Register: func() { rename.Register(server) }},
		{Name: "copy", Group: "file", Register: func() { copytool.Register(server) }},
		{Name: "mkdir", Group: "file", Register: func() { mkdir.Register(server) }},
		{Name: "multiread", Group: "core", Register: func() { multiread.Register(server) }},
		{Name: "agent_tool_help", Group: "core", Register: func() { help.Register(server) }},

		{Name: "convert_encoding", Group: "coding", Register: func() { convertenc.Register(server) }},
		{Name: "bash", Group: "coding", Register: func() { bashtool.Register(server) }},
		{Name: "procexec", Group: "coding", Register: func() { procexec.Register(server) }},
		{Name: "regexreplace", Group: "coding", Register: func() { regexreplace.Register(server) }},
		{Name: "sloc", Group: "coding", Register: func() { sloc.Register(server) }},

		{Name: "proclist", Group: "system", Register: func() { proclist.Register(server) }},
		{Name: "prockill", Group: "system", Register: func() { prockill.Register(server) }},
		{Name: "agentmsg", Group: "system", Hint: "message other Claude Code, Codex and OpenCode sessions", Register: func() { agentmsg.Register(server) }},

		{Name: "ssh", Group: "remote", Hint: "commands and TCP tunnels", Register: func() { ssh.Register(server) }},
		{Name: "profile_search", Group: "remote", Register: func() { ssh.RegisterProfileSearch(server) }},
		{Name: "ssh_key", Group: "remote", Register: func() { sshkey.Register(server) }},
		{Name: "sftp", Group: "remote", Register: func() { sftptool.Register(server) }},
		{Name: "download", Group: "remote", Register: func() { download.Register(server) }},
		{Name: "httpreq", Group: "remote", Hint: "HTTP, WebDAV, OpenAPI, webhooks, SSE and WebSocket", Register: func() { httpreq.Register(server) }},
		{Name: "netcheck", Group: "remote", Register: func() { netcheck.Register(server) }},

		{Name: "query", Group: "data", Register: func() { query.Register(server) }},
		{Name: "sql", Group: "data", Hint: "PostgreSQL, SQL Server, Oracle and MongoDB", Register: func() { mysqltool.RegisterSQL(server) }},
		{Name: "mysql", Group: "data", Register: func() { mysqltool.Register(server) }},
		{Name: "smb", Group: "remote", Register: func() { protocol.RegisterSMB(server) }},
		{Name: "broker", Group: "data", Hint: "MQTT, RabbitMQ and Kafka", Register: func() { protocol.RegisterBroker(server) }},
		{Name: "redis", Group: "data", Register: func() { redistool.Register(server) }},

		{Name: "debug", Group: "analysis", Register: func() { debug.Register(server) }},
		{Name: "analyze", Group: "analysis", Hint: "binary disassembly, decompilation to C, assembly/value search, and persistent user annotations", Register: func() { analyze.Register(server) }},
		{Name: "codegraph", Group: "analysis", Register: func() { codegraph.Register(server) }},
		{Name: "memtool", Group: "analysis", Register: func() { memtool.Register(server) }},
		{Name: "wintool", Group: "windows", Register: func() { wintool.Register(server) }},
	}
}
