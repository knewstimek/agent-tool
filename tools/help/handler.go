package help

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"agent-tool/common"
	"agent-tool/internal/vault"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type HelpInput struct {
	Topic string `json:"topic,omitempty" jsonschema:"overview (default), encoding, indentation, tools, debug, analyze, memtool, wintool, codegraph, troubleshooting. For tools or analyze request sections like tools/ssh,sftp or analyze/decompile"`
}

type HelpOutput struct {
	Content string `json:"content"`
}

// topic is one help document. Text before the first "## " heading is its intro;
// each "## " heading opens a section that can be requested alone as
// "<topic>/<heading>" (a heading "a / b" answers to either name).
type topic struct {
	names []string // names[0] is canonical, the rest are aliases
	doc   func() string
	// indexed topics answer a bare request with the intro plus one summary line
	// per section. A reference that covers many independent tools/operations
	// costs thousands of tokens whole, while the caller needs one part of it.
	indexed bool
}

var topics = []topic{
	{names: []string{"overview"}, doc: helpOverview},
	{names: []string{"encoding"}, doc: helpEncoding},
	{names: []string{"indentation", "indent"}, doc: helpIndentation},
	{names: []string{"tools"}, doc: helpTools, indexed: true},
	{names: []string{"debug", "debugger", "dap"}, doc: helpDebug},
	{names: []string{"analyze", "binary", "disassemble", "pe"}, doc: helpAnalyze, indexed: true},
	{names: []string{"memtool", "memscan", "memory", "scan"}, doc: helpMemtool},
	{names: []string{"wintool", "window", "win", "gui"}, doc: helpWintool},
	{names: []string{"codegraph", "code-graph", "graph", "ast"}, doc: helpCodegraph},
	{names: []string{"troubleshooting", "trouble"}, doc: helpTroubleshooting},
}

type section struct {
	heading string
	body    string
}

func (s section) names() []string {
	names := strings.Split(strings.ToLower(s.heading), " / ")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	return names
}

func splitSections(doc string) (intro string, sections []section) {
	parts := strings.Split(doc, "\n## ")
	for _, p := range parts[1:] {
		heading, body, _ := strings.Cut(p, "\n")
		sections = append(sections, section{strings.TrimSpace(heading), strings.Trim(body, "\n")})
	}
	return strings.TrimRight(parts[0], "\n"), sections
}

// render returns the whole document, its index, or the requested sections.
// want is the comma-separated part after "<topic>/", already lowercased.
func render(t topic, want string) string {
	doc := t.doc()
	var wanted []string
	for _, name := range strings.Split(want, ",") {
		if name = strings.TrimSpace(name); name != "" {
			wanted = append(wanted, name)
		}
	}
	if len(wanted) == 0 && !t.indexed {
		return doc
	}

	intro, sections := splitSections(doc)
	var b strings.Builder
	if len(wanted) == 0 {
		b.WriteString(intro)
		b.WriteString("\n\n## Sections\n")
		for _, s := range sections {
			summary, _, _ := strings.Cut(s.body, "\n")
			fmt.Fprintf(&b, "- %s: %s\n", s.heading, summary)
		}
		fmt.Fprintf(&b, "\nFull text of a section: agent_tool_help(topic=\"%[1]s/<section>\"); several at once: topic=\"%[1]s/a,b\".", t.names[0])
		return b.String()
	}

	shown := make([]bool, len(sections))
	var unknown []string
	for _, name := range wanted {
		found := false
		for i, s := range sections {
			if !slices.Contains(s.names(), name) {
				continue
			}
			found = true
			if !shown[i] {
				shown[i] = true
				fmt.Fprintf(&b, "## %s\n%s\n\n", s.heading, s.body)
			}
		}
		if !found {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		var available []string
		for _, s := range sections {
			available = append(available, s.names()...)
		}
		fmt.Fprintf(&b, "No section named %s in topic %q. Available: %s",
			strings.Join(unknown, ", "), t.names[0], strings.Join(available, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}

func Handle(ctx context.Context, req *mcp.CallToolRequest, input HelpInput) (*mcp.CallToolResult, HelpOutput, error) {
	name, want, _ := strings.Cut(strings.ToLower(strings.TrimSpace(input.Topic)), "/")
	if name = strings.TrimSpace(name); name == "" {
		name = "overview"
	}

	var text string
	if i := slices.IndexFunc(topics, func(t topic) bool { return slices.Contains(t.names, name) }); i >= 0 {
		text = render(topics[i], want)
	} else {
		var available []string
		for _, t := range topics {
			available = append(available, t.names[0])
		}
		text = "Unknown topic: " + name + "\n\n" +
			"Available topics: " + strings.Join(available, ", ")
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}, HelpOutput{Content: text}, nil
}

func Register(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{
		Name: "agent_tool_help",
		Description: `Get tool usage, examples and troubleshooting guidance.`,
	}, Handle)
}

func helpOverview() string {
	return `# agent-tool -- MCP Tool Server for AI Coding Agents

File edits preserve encoding and local line endings. Relative paths use the workspace or MCP root.
The default profile is core. For read/write/edit/grep/calc/toolbox only, use core-lite.
Append tools with +name, e.g. --profile core+copy.
For unlisted tools, use toolbox(operation="describe", tool="ssh", compact=true, tool_operation="execute"),
then toolbox(operation="call", tool="ssh", arguments={...}). Reuse schema_handle for unchanged schemas.

## Current Configuration
- Fallback encoding: ` + common.GetFallbackEncoding() + `

## Find a tool
- toolbox(operation="list") lists tools by group.
- agent_tool_help(topic="tools") lists guides. Request one or more with topic="tools/read,edit".
- For analysis, use topic="analyze" or a section such as "analyze/decompile".
- Dedicated topics: debug, memtool, wintool, codegraph, encoding, indentation, troubleshooting.

## Long calls
Slow calls can return job_id after ~15s. Use toolbox(operation="job", job_action="wait", job_id=...) in the originating MCP session. For procexec use its own wait operation.`
}

func helpEncoding() string {
	return `# Encoding Guide

## How encoding detection works
Priority order:
1. BOM (UTF-8, UTF-16LE, UTF-16BE) -- conclusive, checked first
2. Per-call encoding override (read/multiread/edit/multiedit/write/patch/file_info), then inherited .editorconfig 'charset'
3. BOM-less UTF-16 (detected from NUL-byte layout; chardet does not report it)
4. Valid UTF-8 -- verified, not guessed, so it outranks chardet and never warns
5. chardet auto-detection (confidence >= 50%)
6. Fallback encoding (currently: ` + common.GetFallbackEncoding() + `)

## Retry a file without changing project settings
Pass encoding="EUC-KR", encoding="CP949", or encoding="Shift_JIS" to
read/multiread/edit/multiedit/write/patch/file_info. This overrides .editorconfig; an existing BOM still wins.
The same encoding is preserved on edits. For intentional conversion use convert_encoding.
Malformed input and lossy decoding return an error before writes.

## Setting up for non-UTF-8 projects

### Option 1: .editorconfig (recommended)
Add to your project's .editorconfig:
  [*]
  charset = euc-kr

This is the most reliable method. The charset value is used directly without auto-detection.

### Option 2: Environment variable (persistent, no token cost)
Set AGENT_TOOL_FALLBACK_ENCODING environment variable:
  Windows:  setx AGENT_TOOL_FALLBACK_ENCODING EUC-KR
  Linux:    export AGENT_TOOL_FALLBACK_ENCODING=EUC-KR  (add to ~/.bashrc)

### Option 3: CLI flag (per-session)
Start agent-tool with:
  agent-tool --fallback-encoding EUC-KR

Priority: CLI flag > environment variable > default (UTF-8).
These apply when chardet auto-detection fails (confidence < 50%).

## Supported encodings
UTF-8, UTF-8 BOM, EUC-KR, Shift_JIS, ISO-8859-1, UTF-16BE, UTF-16LE, and more.

## Warning messages
- "Encoding detection failed (low confidence)": chardet couldn't identify the encoding.
  The file is not valid UTF-8 either, so this one is real -- short non-UTF-8
  files are the common case, since chardet needs a decent sample.
  -> Add charset to .editorconfig or set --fallback-encoding.
- "Encoding detected as X (confidence: N%)": chardet is unsure about the result.
  -> If text looks correct, no action needed. If garbled, add charset to .editorconfig.

## Disabling warnings
To suppress encoding warning messages:
  Use set_config with encoding_warnings = false`
}

func helpIndentation() string {
	return `# Indentation Guide

## How indentation detection works
Priority order:
1. Inherited .editorconfig indent_style, indent_size and tab_width (including indent_size=tab); ** path patterns supported
2. File content analysis (up to 8 MiB, no fixed line-count cap; LF/CRLF/CR supported)
3. Legacy protection: if .editorconfig says tabs but file uses spaces, spaces are preserved

## Smart indentation conversion
LLMs typically output spaces. agent-tool auto-converts to match the file's style:
- Spaces -> Tabs (when file uses tabs)
- Tabs -> Spaces (when file uses spaces)
- Spaces 2 -> Spaces 4 (different indent sizes)
- The style around the match wins over the file's majority style, so a block
  indented differently from the rest of the file keeps its own style, alignment
  and indented blank lines
- Column alignment inside a line and the interior of multi-line strings/comments
  in new_string are kept as written
- The nesting of old_string must agree with the file. When several depths fit
  equally well, add surrounding lines to old_string or pass indent_style

## Explicit override
The edit tool supports an 'indent_style' parameter:
- "tabs": Force tab indentation
- "spaces-2": Force 2-space indentation
- "spaces-4": Force 4-space indentation
- "spaces": Force 4-space indentation (default size)

## Setting up .editorconfig
  [*]
  indent_style = tab
  indent_size = 4

  [*.py]
  indent_style = space
  indent_size = 4

  [*.{yml,yaml}]
  indent_style = space
  indent_size = 2`
}

func helpTools() string {
	return `# Tool Reference

memtool, wintool and codegraph have their own topics; analyze and debug have
longer guides under topic="analyze" and topic="debug".

## calc
Integer arithmetic in decimal or 0x hex. Use C precedence. Division truncates toward zero.
calc(expression="0x1000 + 32") returns 0x1000 + 32 = 0x1020 (4128).
Up to 256 bits without wrapping, shifts 0..255. One expression per line, up to 64 lines and 4096 bytes.

## edit
Replace exact text while preserving encoding and local line endings.
old_string matches LF or CRLF. Check echoed non-ASCII replacements for typos.
U+FFFD warns that input text may already be corrupted.

## multiedit
Apply ordered edits atomically to one file. Each edit sees the previous result and its indentation.
Each entry takes old_string, new_string and optional replace_all. Failure leaves the file untouched.

## read
Read numbered text or raster images. SVG stays text. LF, CRLF and CR count as line breaks.
offset accepts a 1-based line, negative from end, "100-200" or [100,200]. end_line is inclusive.
Resume truncated output at next_offset. all=true removes the line cap only.
For a shortened line, retry that line with higher max_line_chars and max_output_chars.
include_hash returns SHA-256 of the raw file bytes.

## write
Create or overwrite a file. Preserves encoding for existing files.
U+FFFD in the content is reported: it means the text was already corrupted
before reaching the tool and the original characters cannot be recovered.

## grep
Search text by regex. Use output_mode=files_with_matches for paths or count for counts.
glob filters by file name (*.go, *.{ts,tsx}) or, with a slash, by path below the search root (src/**/*.go).
Line numbers match read across LF, CRLF and CR. Use before/after for asymmetric context.
Pass next_cursor as cursor for more results. Omit context lines when paging.
Directory scans skip binaries, hidden directories, generated paths and .gitignore/.ignore matches.
Use include_hidden or include_ignored to expand the search.

## glob
Find files by glob pattern; ** spans any number of directories and {a,b} lists alternatives.
Patterns are relative to path and case-sensitive after the first wildcard.
Results are sorted and paged with limit/next_cursor; has_more and truncation are never silent. Root
.gitignore/.ignore matches and generated/hidden paths are skipped by default.

## listdir
List entries. Pass next_cursor as cursor when has_more is true.
Choose files_only or directories_only. Name filters do not prevent traversal of unmatched directories.
Use include=["A*", "*.go"] for multiple globs, counts_only for totals or flat=false for a tree.

## convert_encoding
Convert a file's encoding to a different character set.
Supports: UTF-8, UTF-8-BOM, EUC-KR, Shift_JIS, ISO-8859-1, UTF-16, ASCII, Windows-1252, Big5, GB18030.

## checksum
Compute file hash checksum. Reads raw bytes (no encoding conversion).

## file_info
Returns detailed file metadata: size, encoding, line ending, indentation, line count.
Mixed newlines are reported with separate CRLF, LF, and CR counts.

## diff
Compare two files and output unified diff. Encoding-aware.
Lines are compared with their endings normalized, so files differing only in
line endings report that explicitly instead of an empty diff.

## patch
Apply unified diff patch to a file. Verifies context lines before applying.
Each line keeps its own ending, so a file mixing CRLF and LF is not rewritten,
and a file without a trailing newline does not gain one. Lines the patch adds
take the ending of the line they replace.

## delete
Delete one file/directory, or up to 100 targets with file_paths.
Do not combine file_paths with file_path/path. Batch output aggregates successes, errors, file
and directory counts, and bytes; at most 10 error details are shown.
Directory deletion requires recursive=true.
Recursive deletion is limited to 10,000 items and 100 directory levels. It
refuses filesystem roots, the workspace root, the user home directory, system
paths, and trees containing symlinks. Errors explain why deletion stopped and
whether a partial deletion may have occurred.
Use dry_run=true with recursive=true to preview file/directory counts and bytes.

## rename
Rename or move a file/directory. Uses os.Rename (atomic operation).
Fails if destination already exists.
Use dry_run=true to preview.

## proclist
List running processes with PID, name, command line arguments, and memory usage.
Sensitive data in command lines (passwords, tokens, Bearer) is automatically masked.

## prockill
Kill, suspend, or resume a process by PID or port number.
Supports tree kill (process + all children), signal selection (kill/term/hup/int/stop/cont).
Use signal=stop to suspend and signal=cont to resume a process.
On Linux, can detect and handle zombie processes by signaling their parent.
Use dry_run=true to preview. Safety: refuses PID 0/1 and self.

## procexec
Run a host command. After yield_after_sec the process continues and returns job_id.
Use operation=wait with job_id for completion, status for a snapshot or tail for recent output.
Stopping a wait leaves the job running. cancel terminates the process tree.
timeout_sec limits process lifetime. A timed_out result includes captured output.
background=true returns immediately with no default timeout. Jobs end on server restart.
Use list to find jobs. Up to 32 run at once. Finished jobs remain for an hour.
suspended=true starts detached without capture. Resume with prockill signal=cont.
Use output_view=raw to keep repeated diagnostics or retrieve raw_output_id via toolbox operation=output within 30 minutes.

## ssh
Run remote commands or manage SSH tunnels. Use profile_search for a profile or reuse connection_id for commands.
Connections stay open until disconnect=true or agent-tool exits. set_config ssh_idle_timeout_sec closes unused ones; a running job or transfer is never idle. Use jump_host for a bastion.
Use operation=tunnel_open with connection_profile, mode and targets (array of host:port strings). Select a strict or tofu profile.
local listens on local loopback and remote requests loopback on the SSH server. Supply one target. Check the server GatewayPorts policy before using remote.
dynamic runs local SOCKS5 CONNECT for up to 32 listed targets. Destinations resolve on the AgentTool host.
Omit listen_port to get a free port in listener.listen_port. Use tunnel_list to see active tunnels. Pass tunnel_id to tunnel_close.
Tunnels belong to the current session. ttl_sec defaults to 1800, maximum 86400. timeout_sec limits opening the tunnel.
host_key_check defaults to tofu (trust on first use). strict requires a known_hosts entry for the host name you pass, not its IP. none disables verification.
remote_root persists with connection_id across SSH/SFTP. A failed directory change stops execution.
remote_shell defaults to posix or cmd for Windows drive roots. CMD with remote_root requires PowerShell.
For Windows use powershell_script (UTF-8, max 4 MiB). Preparation counts toward timeout_sec.
Check cleanup_warning for unconfirmed completion or removal of temporary scripts.
For long jobs use operation=start, then wait/status/tail/cancel with job_id.
Nonzero exits set IsError. result_only returns stdout/stderr/exit_code JSON.
Use output_mode=head or tail to change the default head_tail retention.

## profile_search
Find SSH/SFTP, SMB, database, broker, HTTP and webhook profiles by non-secret metadata.
Use kind to filter. Omit query to list. Every word matches part of a name, alias, description, or tag, ignoring case.
Vault results appear first. Set storage to vault or legacy to filter, and check warnings when a source could not be read.
Use limit (default 20, max 100) and pass next_offset as offset with the same filters to continue.
Pass connection_profile to the matching tool. For broker and authenticated HTTP requests, copy kind to profile_kind. sql infers unique names. webhook_open needs only connection_profile.
Through toolbox: operation=call, tool=profile_search, arguments={"kind":"mysql","query":"reporting"}.
For registration and revision history see tools/credential_vault.

## credential_vault
Register encrypted connection profiles. The default local vault opens automatically.
Run agent-tool vault put KIND NAME --help for connection flags. Secrets are entered without echo.
To register without a terminal prompt, pass JSON with --input FILE or --stdin. See tools/vault_json for the fields of each kind.
Kinds for ssh, mysql and redis match the tool name. Use postgres, mssql, oracle or mongodb for sql.
Add --ssh-profile NAME to a database, broker, SMB or HTTP profile to route through SSH automatically. A different ssh_profile cannot override a saved route.
SSH routes resolve targets on the AgentTool host. A loopback destination on a saved route means the SSH server. For private HTTP addresses enable allow_http_private.
Register webhook with --auth bearer or github and optional --port. Enter a secret of at least 16 bytes.
Database flags include --host, --user, --database and --port. Use the Oracle service name or Redis DB number for --database. Vault TLS defaults on.
agent-tool vault put postgres reports --host HOST --user USER --database DB --ssh-profile GATEWAY
For httpreq set --endpoint https://HOST[:PORT] without a path unless the profile has a default.
cloudflare uses api.cloudflare.com/client/v4/. aws requires --service, --region and an AWS HTTPS origin without a port.
api accepts --auth bearer (default), basic, api_key, custom_header or path_token. Use --header for custom_header or to override X-API-Key.
github and gitlab default to api.github.com and gitlab.com. Use GitLab /api/v4/ paths.
s3 takes --region and the exact object store origin. Include the bucket in the path for path-style access.
oci takes --key-file for the signing PEM. Enter tenancy/user/fingerprint when prompted.
For oci and gcp repeat --endpoint for each service host, such as iaas and identity. Requests go only to registered hosts, so list them in --description. Other kinds take one endpoint per profile.
ncloud defaults to ncloud.apigw.ntruss.com.
gcp takes --service-account FILE and optional --scope. azure uses tenant, client ID and secret with optional --scope and defaults to management.azure.com.
docker and kubernetes take --cert-file and --key-file plus optional --ca-file. Omit both client files for a Kubernetes token.
api --auth path_token replaces one {token} in the URL path. For telegram use https://api.telegram.org/getMe without a token.
oauth2 needs --token-url and --grant client_credentials or refresh_token. Optional --scope applies to client credentials. A rotated refresh token creates a new vault revision. Check vault list before editing.
bitwarden uses an organization API key. For EU set --endpoint https://api.bitwarden.eu. Self-hosted servers also need --token-url.
For a one-time import, pipe bw get item ITEM_ID from a separately installed, unlocked Bitwarden CLI into agent-tool vault put KIND NAME --bw-item-stdin with target flags. Token profiles use the password.
vmware targets vCenter /api and synology targets DSM /webapi. Use password logins without interactive challenges. Each call opens and closes a session.
webdav accepts --auth basic or bearer. For private HTTPS origins enable allow_http_private.
Use --host and optional --port for smb, mqtt, amqp and kafka. smb and amqp require --user. See tools/smb and tools/broker.
An optional vault created with vault init --passphrase requires vault unlock before connecting.
Use vault list and vault history KIND NAME to read revisions. Pass --revision N on edits, replacement, and deletion.
Run agent-tool vault import-ssh to copy legacy profiles under new names ending in -vault while keeping the original JSON and keys.
SQLite lives at agent-tool/profiles.sqlite under local app data (Windows) or the user config directory (other systems).
For an automatic vault, keep the matching profiles.sqlite.key file private. It is required to recover a copied database.
For an alternate absolute path set AGENT_TOOL_VAULT_FILE for both AgentTool and the unlock terminal.
Keep aliases, descriptions, and tags free of credentials. Old connections.json files and imported key files still exist on disk.

## vault_json
JSON fields that agent-tool vault put KIND NAME takes with --input FILE or --stdin.
` + vault.ImportRules + `
Protect or delete the JSON file afterwards. It holds the secrets in plain text.
  agent-tool vault put oci prod --input ids.json --key-file key.pem --endpoint https://iaas.REGION.oraclecloud.com --endpoint https://identity.REGION.oraclecloud.com
` + vault.ImportFormats() + `
## ssh_key
Generate a local SSH private key or convert one between PPK, PEM, PKCS#8 and OpenSSH.
  ssh_key(operation="generate", output_path="/keys/server", comment="deploy")
  ssh_key(operation="convert", input_path="server.pem", output_path="server.ppk", output_format="ppk")
Both return public_key, the line to append to ~/.ssh/authorized_keys on the server. Confirm a login with the
new key before removing the old one. generate makes ed25519 (key_type=rsa for servers without it), writes openssh
by default and never replaces an existing file, even with overwrite=true.
convert auto-detects the input format. Output formats: ppk (PuTTY PPK v3), pem (traditional key-specific PEM),
openssh (modern OpenSSH), or pkcs8. RSA, ECDSA and Ed25519 keys are supported; the key type
stays the same, so replace a DSA key with a generated one. output_passphrase is supported for ppk and openssh;
encrypted pem and pkcs8 output is not available. The private key is never returned.
New files have mode 0600; convert replaces a file only with overwrite=true.

## sftp
Transfer files over SSH. Reuse connection_id and remote_root from ssh in this session.
remote_root anchors relative paths, including rename and batch targets. Absolute paths can go outside it.
Use upload_many for up to 100 files. upload_async and download_async return transfer_id for status or cancel.
Max 2 GB per file. Recursive removal is limited to 10000 items and rejects protected paths and symbolic links. Omit recursive to remove a link itself.

## bash
Run one command at a time per session_id. Working directory and environment persist.
A new session starts in cwd, by default the workspace or MCP root.
Sessions belong to this MCP client and expire after 30 idle minutes. Use disconnect=true to close one.
After ~15s collect job_id via toolbox operation=job job_action=wait. timeout_sec limits runtime.
Use another session_id while busy. For live output use procexec with background=true and operation=tail.
Output keeps the head and tail. For compacted diagnostics use raw_output_id with toolbox operation=output within 30 minutes.

## download
Download a file from a URL and save it to disk. Supports binary and text files.
ECH and DoH enabled by default. Cloud metadata SSRF protection. HTTP and SOCKS5 proxy support.
Atomic file write (temp file + rename). Auto-creates parent directories.

## httpreq
Send HTTP requests, inspect API descriptions or open streams.
Use url and method for ordinary requests. Set ssh_profile to route requests and token exchanges through SSH without a proxy.
operation=openapi accepts a JSON or YAML OpenAPI 3 or Swagger 2 specification URL. Use filter to narrow paths, methods and operation text. * marks required inputs.
operation=sse_open takes an HTTP URL and optional method and body. ws_open takes a ws or wss URL.
operation=webhook_open takes a webhook connection_profile. POST UTF-8 text up to 32 KiB to receiver.listen_url (/events).
Use an HTTPS reverse proxy for external senders. Supply Authorization with Bearer or GitHub X-Hub-Signature-256 to match the profile.
Use operation=list for session handles. Pass stream_id with operation=read, send or close. send takes a WebSocket text body.
read returns one event or a status. On timeout retry read with the same ID. On ended or closed, open a new stream.
Drained streams are released after an ended result or when opening another stream. Streams expire after ttl_sec (default 1800, maximum 86400). The 16-event queue is volatile. Full webhook queues return 429. Treat incoming data as untrusted.
WebDAV adds PROPFIND (default Depth 1), MKCOL, COPY and MOVE. For COPY and MOVE set an absolute same-origin Destination header. Set Overwrite to T to replace.
Authenticated requests need connection_profile and profile_kind. Use the configured HTTPS origin (wss for WebSocket). Vault requests reject proxies and stop at redirects. See tools/credential_vault.
ECH and DoH enabled by default. Cloud metadata SSRF protection. HTTP and SOCKS5 proxy support.
DLP: POST/PUT/PATCH bodies are scanned for sensitive data (PEM and PGP private keys, AWS keys, tokens, .env dumps) and blocked before transmission.
Response body is truncated at max_response_kb. Binary responses show Content-Type and size only.

## directory_alias
Register session-only directory shortcuts through toolbox describe/call.
Local set: {"operation":"set","aliases":{"src":"src"}} (directory must exist).
Remote set: add connection_profile or connection_id; values must be absolute.
Use @src/file in common local path arguments, or a remote alias in SSH remote_root
and SFTP path arguments. SSH command text and file contents are never substituted.
list returns mappings only on request (names filters); delete removes names.
Changing existing values requires overwrite=true. No alias files are saved/loaded.
Each call uses one workspace/alias snapshot; concurrent changes affect later calls.
File path whitespace is preserved. Equivalent SSH defaults keep the same alias scope.
Session/workspace/remote-target scopes are separate; names are case-sensitive,
at most 64 aliases per scope. Unknown aliases and .. / rooted / colon suffixes fail.
Use ./@literal for actual names beginning with @. This is not a symlink sandbox.

## copy
Copy a file or directory. Supports recursive directory copying.
Uses atomic write (temp file + rename) and preserves file permissions.
On Windows a destination in use is renamed to NAME_old_XXXXXXXX.EXT (8 hex digits). The next copy to the same destination deletes those no longer in use, and agent-tool deletes its own when it starts. Keep a backup under another name.
Relative paths use the configured workspace or client MCP root; dangerous paths are blocked.

## mkdir
Create a directory. Creates parent directories by default (like mkdir -p).
Supports permission mode in octal (e.g. 0755, 0700) -- applied on Unix/Linux.
Use dry_run=true to preview what would be created.

## multiread
Read up to 50 files. Use file_paths for shared ranges or files for per-file path, offset, limit and encoding.
BOM takes priority. Errors are per file. Hashes are opt-in.
Resume the same list with start_file_index=next_file_index and resume_offset=next_offset (omit if zero).
Only the first resumed file changes its starting line.

## regexreplace
Replace regex matches in text files. Preview with dry_run and use $1 or named captures.
Patterns see original newlines. Use \r?\n for line breaks and (?m)\r?$ for CRLF line ends.
Replacements preserve encoding and local newlines. Patterns requiring CR or replacements containing CR allow explicit newline conversion.
Check error_count and limit_reached. max_files counts matching files. Successful edits persist, so retry only failures.

## query
Read one value from a JSON, YAML or TOML file by a dot-notation path, without loading the file into context.
Format comes from the extension (.json, .yaml/.yml, .toml); pass format=json|yaml|toml for other names.
Supports nested keys (a.b.c), array indices ([0], [-1] for last), and wildcards ([*] for all elements).
Examples: "scripts.build", "services.web.ports[0]", "tool.poetry.name", "users[*].email".
Returns the value with its type; objects and arrays print as JSON, TOML datetimes as RFC3339.

## netcheck
Network diagnostics: external IP, DNS records, TLS certificate and TCP port checks.
One operation per call:
- external_ip: public IPv4 and IPv6 (several detection services with fallback)
- dns: records for host; record_type A, AAAA, MX, CNAME, TXT, NS, SOA (default A);
  DNS over HTTPS by default (use_doh=false for the system resolver, doh_endpoint to override)
- tls: certificate Subject, Issuer, NotBefore/NotAfter, days to expiry, SANs, TLS version, cipher
  for host:port (default 443, timeout_sec default 10, max 30)
- port: whether TCP port on host is OPEN or CLOSED, with response time or the failure
  (refused, timeout, DNS); port required, timeout_sec default 5, max 30

## agentmsg
Send a message to another Claude Code, Codex or OpenCode session on this computer.
agentmsg(operation="list") prints addresses with last activity, directory and title. Filter with app, extend with limit. Codex and OpenCode show open sessions only: closed=true adds closed ones.
agentmsg(operation="send", to="codex:ID", message="Build is done. Run the tests.")
The receiver sees [agentmsg from ADDRESS (agent, not user)] above the text. Answer by sending to that ADDRESS. The reply arrives as a new message, so end the turn instead of waiting for it.
agentmsg(operation="inbox") shows messages that already arrived while you still work, on Codex and Claude Code. Each message is shown once: it does not come again after the turn.
- Codex: handled after the current turn if the session is open, or when it calls operation="inbox". A closed session handles it when next opened, or at once if the user runs codex app-server daemon start.
- OpenCode: a working session sees the message before its next step. A closed session answers too, but in the background where the user does not see it. Prefer open ones. The session must belong to the background server. One started with --standalone is not reachable.
- Claude Code: the session must be running in a terminal, not claude -p. "listening" in the list means a message wakes it. "inbox only" means it must call operation="inbox", or the user can run agent-tool install claude --agentmsg and start a new session.
Two sessions can exchange 20 messages in 5 minutes, counting both directions. After that send fails: report to the user.
Between Claude Code sessions prefer its own SendMessage tool if available.

## mysql
Execute SQL queries on a MySQL/MariaDB server.
With connection_profile, omit host, port, user, password, database and tls. For compact toolbox describe use tool_operation=profile.
SELECT/SHOW/DESCRIBE/EXPLAIN queries return results as formatted table.
Other queries (INSERT/UPDATE/DELETE) return affected rows and last insert ID.
Connection is opened and closed per call (no session pooling).
Connections use utf8mb4 for client, connection, and result text.
Direct connections default to plaintext. Set tls=true for verified TLS. Vault profiles default to TLS.
Defaults: max_rows=1000, max_columns=100, max_value_chars=200,
max_output_chars=32768 (max 131072). Use SQL LIMIT/OFFSET for deterministic paging.

## smb
List a directory or read and write short UTF-8 files on a signed SMB share.
Use vault put smb NAME --host HOST --share SHARE --user USER with optional --domain.
Set connection_profile and operation=list, read or write. Use a relative path and content for writes.
Lists stop at 100 entries and text at 32768 bytes. Set overwrite=true to replace files. Private hosts follow allow_ssh_private.

## broker
Exchange one message with MQTT 5, RabbitMQ AMQP 0-9-1 or Kafka.
Set connection_profile, profile_kind (mqtt, amqp or kafka), topic and operation=read or publish. Supply payload for publish.
MQTT read waits for a matching message. AMQP uses a queue name as topic. Use inspect for counts. Read requeues and can affect ordering or redelivery counts.
Kafka accepts partition and offset. Read starts at the earliest available offset by default. Use offsets to find the range.
Vault flags include --tls=false for plaintext, --vhost for AMQP and --brokers for extra permitted Kafka host:port pairs. Kafka supports SASL PLAIN or anonymous access.
Private hosts follow allow_redis_private. Check broker state before retrying a timed-out publish.

## sql
Query PostgreSQL, SQL Server, Oracle or MongoDB with a vault profile.
Supply connection_profile and query. Add profile_kind if the name is ambiguous. Use exec=true for SQL statements without rows.
{"connection_profile":"reports","query":"SELECT 1"}
For mongodb use a direct host and optional --auth-source. Encode the Extended JSON command as a query string.
{"connection_profile":"catalog","query":"{\"find\":\"books\",\"filter\":{\"year\":2026}}"}
Read commands include find, aggregate, count, distinct, listCollections, listIndexes, dbStats, collStats and ping.
Set exec=true for insert, update, delete, findAndModify or aggregate with $out or $merge.
Defaults to 1000 rows and 30 seconds. Private hosts follow allow_mysql_private.

## redis
Execute Redis commands on a Redis server.
With connection_profile, omit host, port, user, password, db and tls.
Pass the command name separately from args. Commands such as FLUSHALL, EVAL, SUBSCRIBE and SHUTDOWN are blocked.
Results are formatted by type (string, integer, array, nil).
Supports TLS connections. Connection is opened and closed per call.
Direct connections default to plaintext. Vault profiles default to TLS.
Defaults: max_value_chars=200, max_output_chars=32768 (max 131072).

## sloc
Count source lines of code (SLOC) in a file or directory.
Returns per-language summary with file count, total lines, and blank lines.
Recognizes 70+ languages by file extension. Skips node_modules, .git, vendor, dist, build.

## debug
Launch or attach via a DAP adapter. Reuse session_id for later calls.
Stepping waits for a stop or timeout. Use status for pending events and topic="debug" for setup.

## analyze
Static binary analysis of PE/ELF/Mach-O files: decompile to C, disassemble, xref, call graph, headers, strings, user annotations.
Use topic="analyze/<operation>" for one guide. Use "analyze" to find an operation.

## set_config
Change agent-tool runtime configuration.
Supports: fallback_encoding, encoding_warnings, max_file_size_mb, allow_symlinks, workspace.
SSRF policy: allow_http_private (default false), allow_mysql_private, allow_redis_private, allow_ssh_private (default true). Private includes 100.64.0.0/10 (Tailscale, carrier NAT).
SSH pool: ssh_idle_timeout_sec (default 0 keeps pooled connections open; N closes one after N unused seconds).
Network: enable_doh (DNS over HTTPS, default true), enable_ech (Encrypted Client Hello, default true).
Call with no arguments to view current config.`
}

func helpDebug() string {
	return `# Debug Tool Guide (DAP)

## Overview
The debug tool provides interactive debugging via the Debug Adapter Protocol (DAP).
It works with any language that has a DAP-compatible debug adapter.

## Tested Adapters
- Go: dlv (Delve) -- fully tested
- Python: debugpy -- fully tested
- C/C++: codelldb (recommended, open source) -- LLDB-based, reads PDB on Windows
- C/C++: vsdbg -- UNSTABLE: its license check rejects non-VS Code clients even
  after a successful handshake. Use codelldb unless you need MSVC-native debugging.

## Workflow

### 1. Launch -> 2. Set breakpoints -> 3. Continue -> 4. Inspect -> 5. Step -> 6. Disconnect

  launch -> set_breakpoints -> continue (blocks until hit) ->
  stack_trace -> scopes -> variables -> evaluate ->
  next/step_in/step_out -> continue -> ... -> disconnect

## Adapter Recipes (copy-paste ready)

### Go (dlv)
  Install: go install github.com/go-delve/delve/cmd/dlv@latest

  debug(operation="launch",
        adapter_command="dlv", adapter_args=["dap"],
        launch_args='{"program":"./","mode":"debug","cwd":"/path/to/project"}')

  With registers:
  launch_args='{"program":"./","mode":"debug","cwd":"/path/to/project","showRegisters":true}'

  IMPORTANT: "program" should be "./" (relative) with "cwd" set to the project directory.
  Using an absolute path for "program" may fail if it points to a directory.

### Python (debugpy)
  Install: pip install debugpy

  Stdio mode (recommended -- single step):
  debug(operation="launch",
        adapter_command="python", adapter_args=["-m", "debugpy.adapter"],
        launch_args='{"program":"/path/to/script.py","cwd":"/path/to/project","console":"internalConsole"}')

  TCP mode (alternative -- two steps):
  Step 1: Run in terminal: python -m debugpy.adapter --host 127.0.0.1 --port 5679
  Step 2: debug(operation="attach", address="127.0.0.1:5679",
        launch_args='{"program":"/path/to/script.py","request":"launch","console":"internalConsole"}')

### C/C++ (codelldb -- recommended)
  Install: Download from https://github.com/vadimcn/codelldb/releases
  Or install the CodeLLDB VS Code extension.

  debug(operation="launch",
        adapter_command="/path/to/codelldb",
        adapter_args=["--port", "0"],
        launch_args='{"type":"lldb","program":"/path/to/binary","cwd":"/path/to/project","stopOnEntry":true}')

### C/C++ (vsdbg -- UNSTABLE, requires VS Code C++ extension installed)
  A rejection reading "C/C++ Debugging is supported only in Microsoft versions
  of VS Code" is the license check above; switch to codelldb.

  vsdbg requires adapterID="cppvsdbg" and clientID="vscode".
  Set "type":"cppvsdbg" and "__clientID":"vscode" in launch_args.

  debug(operation="launch",
        adapter_command="/path/to/vsdbg.exe",
        adapter_args=["--interpreter=vscode"],
        launch_args='{"type":"cppvsdbg","__clientID":"vscode","__clientName":"Visual Studio Code","program":"/path/to/binary.exe","cwd":"/path/to/project","console":"internalConsole","stopAtEntry":true}')

  vsdbg is typically located at:
  Windows: %USERPROFILE%/.vscode/extensions/ms-vscode.cpptools-*/debugAdapters/vsdbg/bin/vsdbg.exe
  Linux/Mac: ~/.vscode/extensions/ms-vscode.cpptools-*/debugAdapters/vsdbg/bin/vsdbg

## Key Operations Reference

  Core:
    set_breakpoints: source_path + breakpoints='[{"line":42},{"line":100,"condition":"x > 5"}]'
    continue/next/step_in/step_out: blocks until stopped (timeout_sec to limit wait)
    stack_trace: returns frame IDs -> use frame_id for scopes/evaluate
    scopes: returns scope names + variablesReference IDs -> use for variables
    variables: returns variable names, values, and nested references
    evaluate: expression evaluation with context (repl/watch/hover)
    threads: list all threads/goroutines
    status: session state + recent events (non-blocking)
    disconnect: end session and clean up

  Breakpoints:
    set_function_breakpoints: breakpoints='[{"name":"main.Run"}]'
    set_exception_breakpoints: filters='["raised","uncaught"]'
    set_data_breakpoints: breakpoints='[{"dataId":"...","accessType":"write"}]'
    data_breakpoint_info: query if data breakpoint can be set (name + variables_reference)
    set_instruction_breakpoints: breakpoints='[{"instructionReference":"0x4000"}]'

  Execution control:
    step_back / reverse_continue: reverse debugging (adapter must support)
    restart_frame: restart from a stack frame (frame_id)
    goto: jump to a target (target_id from goto_targets)
    goto_targets: list possible jump targets (source_path + line)
    step_in_targets: list possible step-in targets (frame_id)
    pause: suspend execution
    terminate: graceful termination (debuggee handles it)
    restart: restart the debug session

  Modification:
    set_variable: change variable value (variables_reference + name + value)
    set_expression: change expression value (expression + value + frame_id)

  Memory / disassembly:
    disassemble: disassemble from memory_reference (count = instruction count;
                 show_bytes=true adds the instruction bytes column)
    read_memory: read bytes from memory_reference (count = byte count, returns base64)
    write_memory: write base64 data to memory_reference

  Info:
    modules: loaded modules/libraries (with symbol status)
    resolve_address: map address to module+offset (memory_reference='0x7ffe5488')
    loaded_sources: all loaded source files
    source: get source code by source_reference
    exception_info: current exception details (thread_id)
    completions: auto-completion suggestions (text + frame_id)
    cancel: cancel a pending request (request_id)
    terminate_threads: terminate specific threads (thread_ids='[1,2]')

  Bounded output and paging:
    variables/completions/loaded_sources: start + max_results (default 200, max 10000)
    modules: start_module + module_count (module_count defaults to max_results)
    variable/evaluation values: max_value_chars (default 4000, max 100000)
    all listed operations: max_output_chars (default 32768, max 131072)
    A continuation hint reports the next start/start_module when more data exists.

## Adapter-Specific Notes

### AdapterID / "type" field
  Some adapters (vsdbg) require a specific adapterID in the DAP initialize handshake.
  If launch_args contains "type", that value is used as adapterID.
  Otherwise, the adapter binary filename (without extension) is used.
  If initialize fails, try adding "type" to launch_args with the adapter's expected ID.

### Client ID / Client Name
  Some adapters check clientID for licensing (vsdbg requires "vscode").
  Use the dedicated client_id and client_name parameters for common overrides.
  For advanced cases, __ (double underscore) prefixed keys in launch_args are
  meta fields consumed by this tool and stripped before sending to the adapter.
  Example: "__clientID":"vscode" in launch_args has the same effect as client_id="vscode".
  Priority: dedicated parameter > __ meta field > default ("agent-tool").

### Registers
  Registers are exposed through scopes -> variables, NOT a separate operation.
  The adapter must include a "Registers" scope in the scopes response.
  - dlv: set "showRegisters":true in launch_args
  - codelldb/lldb-dap: registers shown by default
  - debugpy: not applicable (Python has no CPU registers)

### Features vary by adapter
  operation=status after launch lists what the adapter supports. An unsupported
  operation returns an error, which is normal: dlv has disassemble but not
  modules, debugpy the reverse. A missing feature (registers, conditional
  breakpoints) is usually a launch_args setting of that adapter, not a tool limit.

### Release builds
  Optimized builds show <optimized out> or wrong values, skip lines, drop stack
  frames, and set_variable can report success without effect. Rebuild
  unoptimized when variable inspection matters.

### Breakpoint Timing
  Set breakpoints AFTER launch but BEFORE the first continue.
  The tool sends configurationDone automatically on the first continue.

## Using Other Adapters
  Any DAP adapter works. For an unlisted one, check its docs for:
     - stdio vs TCP mode
     - required launch_args fields (program, cwd, request, ...)
     - the "type" value it expects (e.g. "cppvsdbg" for vsdbg)
  initialize failing with a vague error is usually a wrong adapterID: set "type"
  in launch_args. If launch succeeds but nothing runs, operation=status shows
  the error events (e.g. a license restriction).

## Tips
- If timeout occurs, use operation=status to check state and poll events
- Variables use reference IDs -- get them from scopes response
- References are only valid while stopped; they reset on continue
- Max 5 concurrent debug sessions (oldest evicted at capacity)
- Sessions auto-expire after 30 minutes of inactivity
- Always disconnect when done to clean up adapter processes

## Debugging Tips for Specific Scenarios

### Node.js under codelldb (LLDB)
  When debugging Node.js scripts under codelldb, async operations (setTimeout,
  setImmediate, Promise callbacks) may NOT execute -- Node's event loop doesn't
  tick properly under LLDB's stdio capture.
  Workaround: Use synchronous scripts only. Replace async patterns with sync
  equivalents (e.g., require() instead of dynamic import, synchronous loops
  instead of setTimeout).

### LLDB commands via evaluate
  codelldb supports LLDB native commands through evaluate with context="repl".
  Example: evaluate(expression="breakpoint set -a 0x7470", context="repl")
  These may return empty "Result: " strings but still execute successfully.
  Use "breakpoint list" to verify breakpoints were set.
  This is useful for instruction-level breakpoints when set_instruction_breakpoints
  fails (some adapters have parsing issues with hex addresses).

### Reading native code / DLL internals
  Use codelldb with read_memory and disassemble for low-level inspection.
  For native addon analysis (e.g., .node files), load them in a host process
  (Node.js for .node files) and set instruction breakpoints at known RVAs.
  Runtime address = the module's loaded base (operation=modules, or
  resolve_address on any address inside it) + RVA. ASLR moves DLLs, so the
  preferred base in the PE header (often 0x180000000) is usually not it.`
}

func helpTroubleshooting() string {
	return `# Troubleshooting

## Garbled text / encoding issues
Symptom: Korean, Japanese, or other non-ASCII text appears as garbage characters.

Cause: The file is encoded in EUC-KR, Shift-JIS, etc., but chardet couldn't detect it
(common with short files or files with little non-ASCII content).

Solutions (pick one):
1. Add to .editorconfig:
   [*]
   charset = euc-kr

2. Restart agent-tool with --fallback-encoding:
   agent-tool --fallback-encoding EUC-KR

## Indentation mismatch
Symptom: File uses tabs but edit introduces spaces (or vice versa).

Solutions:
1. Add .editorconfig with indent_style = tab
2. Use the edit tool's indent_style parameter: "tabs" or "spaces-4"

## old_string not found
Cause: The text you're trying to match doesn't exist exactly in the file.
Common reasons:
- Indentation differs (tabs vs spaces) -- agent-tool handles this automatically
- Line endings differ (CRLF vs LF) -- agent-tool matches either, including files
  that mix both
- Invisible characters or encoding differences
- The text was already changed

## File encoding changed after edit
This shouldn't happen -- agent-tool preserves the original encoding.
If it does, check:
1. Is .editorconfig charset set correctly?
2. Was the file originally in the expected encoding?
3. Report as a bug if encoding changes unexpectedly.

## Current server configuration
- Fallback encoding: ` + common.GetFallbackEncoding() + `
- Encoding warnings: ` + fmt.Sprintf("%v", common.GetEncodingWarnings()) + `
- Max file size: ` + fmt.Sprintf("%d MB", common.GetMaxFileSize()/(1024*1024)) + `
- Allow symlinks: ` + fmt.Sprintf("%v", common.GetAllowSymlinks()) + `
- Use set_config to change at runtime, or --fallback-encoding <CHARSET> at startup`
}

func helpMemtool() string {
	return `# Memory Tool (memtool)

Process memory tool for reverse engineering and game hacking.
CheatEngine-style: search, filter, write, read_chain, pointer scan, struct search, diff.

## Long scans
A call still running after ~15s (large search/snapshot/filter/pointer_scan/diff) returns a job_id;
collect it with toolbox operation=job job_action=wait. job_action=cancel stops the scan within one
chunk; a cancelled filter is rolled back, so the session keeps its previous matches. While a session
is busy, other calls on it fail fast instead of queueing.

## Platform Support
Windows and Linux. macOS is not supported.

## Operations

### wait_open - Wait for new process instances (Windows)
  memtool(operation="wait_open", process_path="C:\\Apps\\Example.exe", timeout_sec=30, max_matches=2, poll_interval_ms=5)
  Watches new instances by full executable path. Skips PIDs with a retained memtool handle.
  poll_interval_ms accepts 1-1000 (default 20). Shorter intervals increase polling cost.
  Returns PID and session_id for each opened read-only handle. Default max_matches=1.
  If the deadline arrives first, returns any opened sessions or an error if none opened.
  Use the session_id with read, read_chain, info, or close. Close when finished.

### regions - List memory regions
  memtool(operation="regions", pid=1234)
  memtool(operation="regions", pid=1234, protection="rw")

### search - Initial value scan (creates session)
  memtool(operation="search", pid=1234, value_type="int32", value="100")
  memtool(operation="search", pid=1234, value_type="bytes", value="4D 5A 90 00")
  memtool(operation="search", pid=1234, value_type="int32")  # unknown initial value
  Omit 'value' for unknown initial value scan -- takes a full snapshot and
  lets you filter by changed/unchanged/increased/decreased.

### filter - Narrow matches (requires session_id)
  memtool(operation="filter", session_id="abc", filter_type="decreased")
  memtool(operation="filter", session_id="abc", filter_type="exact", value="95")
  Types: exact, changed, unchanged, increased, decreased

### undo - Restore previous filter state
  memtool(operation="undo", session_id="abc")

### read - Hex dump at address
  memtool(operation="read", pid=1234, address="0x7FF6A1B20000", length=128)

### read_chain - Resolve base+offset pointer chains (batched)
  Cheat-Engine semantics: p=deref(base); deref each middle offset; last offset
  is added (not dereferenced); then the value is read at the final address.
  Batch many chains in one call so you don't need one read per pointer level.
  memtool(operation="read_chain", pid=1234, chains='[
    {"base":"0x7FF6..","offsets":["0x10","0x8","0x0"],"type":"int32","label":"hp"},
    {"base":"0x7FF6..","offsets":["0x20"],"type":"float32","label":"x"}]')
  Single chain (flat form): address + offsets + value_type
  memtool(operation="read_chain", pid=1234, address="0x7FF6..",
	offsets="0x10, 0x8, 0x0", value_type="int32")
  Offsets are signed (e.g. "-0x8"). Empty offsets reads directly at base.
  type omitted -> hex dump (length bytes). ptr_size=4 for a 32-bit target.
  Broken chains report the exact step that failed (e.g. "BROKEN at step 2").

### write - Modify memory at address
  memtool(operation="write", pid=1234, address="0x...", value_type="int32", value="999")
  memtool(operation="write", pid=1234, address="0x...", value_type="bytes", value="90 90 90 90")

### disasm - Disassemble live process memory
  memtool(operation="disasm", pid=1234, address="0x7FF6A1B20000")
  memtool(operation="disasm", pid=1234, address="0x...", count=100, arch="x86", mode=64)
  memtool(operation="disasm", pid=1234, address="0x...", arch="arm", mode=64)
  x86/x64/ARM/ARM64. Lines are address + instruction; show_bytes=true adds the hex encoding column.

### struct_search - Multi-field pattern search
  memtool(operation="struct_search", pid=1234,
	struct_pattern='[{"offset":0,"type":"int32","value":"100"},{"offset":4,"type":"int32","value":"50"}]')

### pointer_scan - Find pointer chains to an address
  memtool(operation="pointer_scan", pid=1234, address="0x...", max_depth=3, max_offset=4096)

### diff - Compare memory snapshots
  memtool(operation="diff", pid=1234)             # take first snapshot
  memtool(operation="diff", session_id="abc")      # compare with current

### force_dacl - Bypass a same-user process's hardened DACL (Windows, opt-in)
  memtool(operation="read", pid=1234, address="0x...", force_dacl=true)
  When a normal open is denied, temporarily rewrites the target's DACL, opens
  the handle, then restores the original DACL. Only for same-user targets that
  hardened their own DACL -- cannot bypass higher-integrity, other-user, or
  PPL/anti-cheat processes.

### info / close - Session management
  memtool(operation="info", session_id="abc")
  memtool(operation="close", session_id="abc")

## CheatEngine Workflow

### Known value:
  1. search(pid, value_type="int32", value="100") -> session, N matches
  2. [value changes] -> filter(session, filter_type="decreased")
  3. [value changes] -> filter(session, filter_type="exact", value="95")
  4. info(session) -> addresses + current values
  5. write(pid, address, value_type="int32", value="999") -> modify
  6. close(session)

### Unknown initial value:
  1. search(pid, value_type="int32") -> session (snapshot taken)
  2. [value changes] -> filter(session, filter_type="changed") -> N matches
  3. [value stable]  -> filter(session, filter_type="unchanged")
  4. [value changes] -> filter(session, filter_type="decreased")
  5. info(session) -> narrowed addresses
  6. write + close

## Session/Performance
  - Max 3 sessions (oldest evicted), 10min idle timeout
  - Up to 100M matches per session; snapshots and diff handle multi-GB processes
  - Undo stack: up to 5 levels

## Permissions
  - Windows: same-user processes work without elevation. memtool auto-enables
    SeDebugPrivilege, so running elevated (Administrator) additionally allows
    reading DACL-hardened or higher-integrity processes. PPL/anti-cheat
    (kernel-protected) processes cannot be read from user mode at any privilege.
  - Linux: same-user or root, or CAP_SYS_PTRACE`
}

func helpWintool() string {
	return `# wintool -- Windows GUI Automation

Windows-only tool for finding, inspecting, and controlling windows.
macOS and Linux are not supported.

## Operations

### Discovery
  - list: Enumerate all top-level windows (HWND, PID, title, class, rect, visible)
    Supports filters: title, class, pid
  - find: Search windows by title/class/PID (at least one required)
  - tree: Show child window/control hierarchy of a specific window
  - inspect: Detailed info (styles, rect, client area, children count)

### Observation
  - screenshot: Capture a window as base64 PNG (works even if occluded)
    Max resolution: 4096x4096. Default: returns ImageContent (base64).
    Use save_path="temp" for temp file, or save_path="/path/to/file.png".
  - clipboard: Read image from system clipboard as PNG
    Use after Win+Shift+S or image copy.
    Default: returns ImageContent (base64). Use save_path for file output.
  - gettext: Read text from a window/control via WM_GETTEXT

### Interaction
  - settext: Set text on a window/control via WM_SETTEXT
  - click: Click at client-relative coordinates (left/right/middle)
  - type: Send keyboard characters to a GUI window or a console (cmd/PowerShell)
    Tip: type + send(msg=0x0100, wparam=0x0D) injects commands into terminals/IDEs
  - send: Raw SendMessage/PostMessage with custom msg/wParam/lParam
  - close: Send WM_CLOSE to a window
  - focus: Bring window to foreground (SetForegroundWindow)
  - show: Change window state (show/hide/minimize/maximize/restore)
  - move: Move and/or resize a window

## Workflow Examples

### Read clipboard image (e.g. after Win+Shift+S):
  1. clipboard -> returns ImageContent (agent can "see" it directly)
  2. Or: clipboard(save_path="temp") -> saves to temp file, read it later

### Find and screenshot a window:
  1. list (or find title="Notepad") -> get HWND (e.g. 0x1A2B3C)
  2. screenshot(hwnd="0x1A2B3C") -> returns ImageContent (agent can "see" it)
  3. tree(hwnd="0x1A2B3C") -> find Edit control HWND
  4. gettext(hwnd=edit_hwnd) -> read current text

### Automate a GUI application:
  1. find(title="MyApp") -> HWND
  2. tree -> find button/edit controls
  3. settext(hwnd=edit_ctrl, text="input value")
  4. click(hwnd=button_ctrl, x=10, y=10) -> click the button
  5. screenshot -> verify result

### Low-level message control:
  send(hwnd, msg=0x0111, wparam=button_id) -> WM_COMMAND
  send(hwnd, msg=0x0010) -> WM_CLOSE

## Notes
  - HWND is specified as hex string: "0x1A2B3C" or "1A2B3C"
  - Coordinates for click are client-relative (not screen coordinates)
  - SetForegroundWindow may fail if agent-tool is not the foreground process
  - screenshot/clipboard return ImageContent by default (base64 PNG)
    Use save_path to save to file instead (save_path="temp" or absolute path)`
}

func helpCodegraph() string {
	return `# codegraph - AST-based Code Indexing

Indexes symbols, calls and inheritance of a project for precise lookup without
grep noise. No compiler or language server is needed.

## Operations

  codegraph(operation="index", path="/project/root")
    Build or update the code index. Incremental: only re-parses changed files.
    Creates .codegraph.db at the project root (add to .gitignore).

  codegraph(operation="find", name="Monster", path="/project/root")
    Find symbol definitions by name. Searches name and qualified_name.

  codegraph(operation="callers", name="takeDamage", path="/project/root")
    Find all call sites that invoke a function/method.

  codegraph(operation="callees", name="main", path="/project/root")
    Find all functions called by a function (within its body).

  codegraph(operation="symbols", path="/path/to/file.cpp")
    List all symbols in a file (classes, functions, calls). No index needed.
    symbols and callees support offset + max_results (default 500, max 100000)
    and max_output_chars (default 32768, max 131072). Follow the returned
    next-offset hint to continue.

  codegraph(operation="methods", name="Monster", path="/project/root")
    List all methods of a class.

  codegraph(operation="inherits", name="Dog", path="/project/root")
    Show inheritance hierarchy (parents and children).

  codegraph(operation="stats", path="/project/root")
    Project statistics: file/class/function/method/call counts by language.

  codegraph(operation="importers", name="dap_server.h", path="/project/root")
    Find all files that import/include a given file.

  codegraph(operation="unused", path="/project/root")
    Find functions/methods defined but never called (dead code detection).

  codegraph(operation="call_tree", name="HandleRequest", path="/project/root", depth=3, direction="up")
    Recursive call hierarchy. direction: up (callers) or down (callees). Default depth 3.

## Workflow

  1. codegraph(operation="index", path="/project/root")   -- build index (once)
  2. codegraph(operation="stats")                          -- project overview
  3. codegraph(operation="find", name="Player")            -- find definitions
  4. codegraph(operation="methods", name="Player")          -- list methods
  5. codegraph(operation="callers", name="takeDamage")      -- who calls this?
  6. codegraph(operation="call_tree", name="takeDamage", direction="up")  -- full call chain
  7. codegraph(operation="unused")                          -- dead code
  8. After editing, re-run index to update changed files

## Supported Languages

  C/C++ (.cpp, .cc, .cxx, .c, .h, .hpp, .hxx, .hh)
  Python (.py), Go (.go), C# (.cs), Rust (.rs), Java (.java)

## Filtering

  Automatically skips: .git, node_modules, __pycache__, build, bin, obj,
  venv, .venv, vendor, third_party, dist, target, and other non-source dirs.
  Respects .gitignore if present at the project root.

## Key Points

  - symbols parses one file directly; the other lookups read the index, so run index first
  - Index is local per-project (.codegraph.db); updates re-parse only changed files
  - call_tree replaces chaining callers/callees calls by hand`
}
