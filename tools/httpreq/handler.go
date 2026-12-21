package httpreq

import (
	"agent-tool/internal/vault"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"agent-tool/common"
	"agent-tool/tools/ssh"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultTimeoutSec  = 30
	maxTimeoutSec      = 120
	defaultMaxRespKB   = common.DefaultOutputChars / 1024
	maxMaxRespKB       = common.HardOutputChars / 1024
	defaultContentType = "application/json"
	defaultUserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
)

var allowedMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

type HTTPReqInput struct {
	Operation string `json:"operation,omitempty" jsonschema:"request (default), openapi, webhook_open, sse_open, ws_open, read, send, list or close"`
	StreamID  string `json:"stream_id,omitempty" jsonschema:"Required for read, send and close. Use list for IDs in this session."`
	Filter    string `json:"filter,omitempty" jsonschema:"OpenAPI path, method or operation text"`
	TTL       int    `json:"ttl_sec,omitempty" jsonschema:"Stream lifetime, default 1800, max 86400"`

	SSHProfile        string            `json:"ssh_profile,omitempty" jsonschema:"Optional SSH profile. Defaults to the saved route."`
	URL               string            `json:"url,omitempty" jsonschema:"Request, stream or API specification URL"`
	Method            string            `json:"method,omitempty" jsonschema:"Required for request. openapi and sse_open default to GET. ws_open uses GET. WebDAV adds PROPFIND, MKCOL, COPY and MOVE."`
	Body              string            `json:"body,omitempty" jsonschema:"HTTP request body or WebSocket text for send. Omit for ws_open."`
	Headers           map[string]string `json:"headers,omitempty" jsonschema:"Custom headers such as Accept. Omit authentication headers managed by the profile."`
	ContentType       string            `json:"content_type,omitempty" jsonschema:"Content-Type header. Default: application/json"`
	TimeoutSec        interface{}       `json:"timeout_sec,omitempty" jsonschema:"Timeout in seconds. Default 10 for read/send and 30 for requests. Max 120."`
	ProxyURL          string            `json:"proxy_url,omitempty" jsonschema:"HTTP or SOCKS5 proxy URL. Omit with connection_profile or ssh_profile."`
	NoDoH             interface{}       `json:"no_doh,omitempty" jsonschema:"Disable DNS over HTTPS (default false)"`
	NoECH             interface{}       `json:"no_ech,omitempty" jsonschema:"Disable Encrypted Client Hello (default false)"`
	MaxResponseKB     interface{}       `json:"max_response_kb,omitempty" jsonschema:"Maximum response body size in KB. Default: 32, Max: 128"`
	ConnectionProfile string            `json:"connection_profile,omitempty" jsonschema:"Vault profile name. Required for webhook_open."`
	ProfileKind       string            `json:"profile_kind,omitempty" jsonschema:"Use the kind from profile_search with authenticated requests. Optional for webhook_open."`
}

type HTTPReqOutput struct {
	Result     string `json:"result"`
	StatusCode int    `json:"status_code"`
}

func Handle(ctx context.Context, req *mcp.CallToolRequest, input HTTPReqInput) (*mcp.CallToolResult, HTTPReqOutput, error) {
	ctx = common.WithToolRequest(ctx, req)
	switch input.Operation {
	case "", "request", "openapi", "ws_open", "sse_open":
	case "webhook_open", "read", "send", "close", "list":
		return streamControl(ctx, input)
	default:
		return errorResult("unknown operation; see tools/httpreq")
	}
	if input.Operation == "ws_open" {
		if strings.HasPrefix(input.URL, "wss://") {
			input.URL = "https://" + strings.TrimPrefix(input.URL, "wss://")
		} else if strings.HasPrefix(input.URL, "ws://") {
			input.URL = "http://" + strings.TrimPrefix(input.URL, "ws://")
		}
		if input.Body != "" || input.Method != "" && !strings.EqualFold(input.Method, "GET") {
			return errorResult("use send after ws_open")
		}
	}
	profileRequest := strings.TrimSpace(input.ConnectionProfile) != ""
	if !profileRequest && input.ProfileKind != "" {
		return errorResult("profile_kind requires connection_profile")
	}
	// Validate URL
	if strings.TrimSpace(input.URL) == "" {
		return errorResult("url is required")
	}
	parsedURL, err := url.Parse(input.URL)
	if err != nil {
		return errorResult(fmt.Sprintf("invalid URL: %v", err))
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return errorResult("only http and https URLs are supported")
	}

	// SSRF policy check — warn on private IP access (helps detect prompt injection)
	ip, ssrfWarning, ssrfErr := common.CheckHostSSRF(ctx, parsedURL.Hostname(), (!profileRequest || localEndpoint(input.ProfileKind)) && common.GetAllowHTTPPrivate(), "http")
	if ssrfErr != nil {
		return errorResult(ssrfErr.Error())
	}

	// Validate method
	input.Method = strings.ToUpper(strings.TrimSpace(input.Method))
	if input.Method == "" {
		if input.Operation == "" || input.Operation == "request" {
			return errorResult("method is required")
		}
		input.Method = "GET"
	}
	if !allowedMethods[input.Method] && !(profileRequest && input.ProfileKind == "webdav" && davMethod(input.Method)) {
		return errorResult(fmt.Sprintf("unsupported method: %s (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS; DAV methods require a webdav profile)", input.Method))
	}

	// DLP: scan outbound body for sensitive data before transmission.
	// All methods with a body are checked — DELETE/GET can also carry bodies
	// that exfiltrate secrets to attacker-controlled servers.
	if input.Body != "" {
		if matches := common.ScanSensitiveData(input.Body); len(matches) > 0 {
			msg := common.FormatDLPBlock(matches)
			return errorResult(msg)
		}
	}

	// Defaults
	timeoutSec, ok := common.FlexInt(input.TimeoutSec)
	if !ok {
		return errorResult("timeout_sec must be an integer")
	}
	maxResponseKB, ok := common.FlexInt(input.MaxResponseKB)
	if !ok {
		return errorResult("max_response_kb must be an integer")
	}
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSec
	}
	if timeoutSec > maxTimeoutSec {
		return errorResult(fmt.Sprintf("timeout_sec exceeds maximum (%d)", maxTimeoutSec))
	}
	if maxResponseKB <= 0 {
		maxResponseKB = defaultMaxRespKB
	}
	if maxResponseKB > maxMaxRespKB {
		return errorResult(fmt.Sprintf("max_response_kb exceeds maximum (%d)", maxMaxRespKB))
	}
	if input.ContentType == "" {
		input.ContentType = defaultContentType
	}
	maxRespBytes := int64(maxResponseKB) * 1024

	noDoH := common.FlexBool(input.NoDoH)
	noECH := common.FlexBool(input.NoECH)

	// Create HTTP client
	client, err := common.NewHTTPClient(common.HTTPClientConfig{
		TimeoutSec: timeoutSec,
		ProxyURL:   input.ProxyURL,
		EnableDoH:  !noDoH && common.GetEnableDoH(),
		EnableECH:  !noECH && common.GetEnableECH(),
	})
	if err != nil {
		return errorResult(fmt.Sprintf("client setup failed: %v", err))
	}
	var route *ssh.Route
	var logout func()
	cleanup := func() {
		if logout != nil {
			logout()
		}
		client.CloseIdleConnections()
		route.Close()
	}
	handedOff := false
	defer func() {
		if !handedOff {
			cleanup()
		}
	}()
	var credential vault.Credentials
	if profileRequest {
		input.ProfileKind = strings.ToLower(strings.TrimSpace(input.ProfileKind))
		if !vault.IsHTTP(input.ProfileKind) {
			return errorResult("expected HTTP profile_kind")
		}
		credential, err = vault.Resolve(ctx, input.ProfileKind, strings.TrimSpace(input.ConnectionProfile))
		if err != nil {
			return errorResult(err.Error())
		}
	}
	routeName, err := ssh.SelectRoute(input.SSHProfile, credential.SSHProfile)
	if err != nil {
		return errorResult(err.Error())
	}
	if routeName != "" {
		if input.ProxyURL != "" {
			return errorResult("cannot combine ssh_profile and proxy_url")
		}
		connectCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		route, err = ssh.OpenRoute(connectCtx, routeName)
		cancel()
		if err != nil {
			return errorResult(err.Error())
		}
		tr := client.Transport.(*http.Transport)
		tr.DialContext = routedDial(route.DialContext, parsedURL.Hostname(), ip)
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	// Build request
	var bodyReader io.Reader
	if input.Body != "" {
		bodyReader = strings.NewReader(input.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, input.Method, input.URL, bodyReader)
	if err != nil {
		return errorResult(fmt.Sprintf("request creation failed: %v", err))
	}

	httpReq.Header.Set("User-Agent", defaultUserAgent)
	if input.Body != "" || input.ProfileKind == vault.OCI && (input.Method == "POST" || input.Method == "PUT" || input.Method == "PATCH") {
		httpReq.Header.Set("Content-Type", input.ContentType)
	}
	// Apply custom headers, but block hop-by-hop headers that could
	// interfere with transport-level behavior or enable request smuggling.
	for k, v := range input.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		lower := strings.ToLower(k)
		if lower == "host" || lower == "content-length" || lower == "transfer-encoding" {
			continue
		}
		httpReq.Header.Set(k, v)
	}
	redact := func(text string) string { return text }
	maxReadBytes := maxRespBytes + 1
	if profileRequest {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		redact, logout, err = authorizeProfile(ctx, httpReq, input, client, credential)
		if err != nil {
			return errorResult(err.Error())
		}
		// Leave room to redact credentials that straddle the displayed boundary.
		maxReadBytes += 256 * 1024
	}

	if input.Operation == "sse_open" || input.Operation == "ws_open" {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client.Transport.(*http.Transport).ResponseHeaderTimeout = time.Duration(timeoutSec) * time.Second
		result, out, err := openStream(ctx, input, httpReq, client, redact, cleanup, &handedOff, int(maxRespBytes), ssrfWarning)
		if result.IsError {
			return prefixWarning(ssrfWarning, result, out, err)
		}
		return result, out, err
	}
	// Execute
	resp, err := common.DoRequestWithECH(ctx, client, httpReq, !noECH && common.GetEnableECH())
	if err != nil {
		if profileRequest {
			return errorResult("vault HTTP request failed before receiving a response")
		}
		msg := fmt.Sprintf("request failed: %v", err)
		if ssrfWarning != "" {
			msg = ssrfWarning + "\n\n" + msg
		}
		return errorResult(msg)
	}
	defer resp.Body.Close()
	if input.Operation == "openapi" && resp.StatusCode/100 == 2 {
		result, out, err := apiIndex(resp.Body, input.Filter, redact, int(maxRespBytes))
		return prefixWarning(ssrfWarning, result, out, err)
	}

	// Format response header
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("HTTP %s %s\n", input.Method, redact(input.URL)))
	sb.WriteString(fmt.Sprintf("Status: %s\n", redact(resp.Status)))

	ct := resp.Header.Get("Content-Type")
	if ct != "" {
		sb.WriteString(fmt.Sprintf("Content-Type: %s\n", redact(ct)))
	}
	if resp.ContentLength >= 0 {
		sb.WriteString(fmt.Sprintf("Content-Length: %d\n", resp.ContentLength))
	}

	// HEAD requests have no body
	if input.Method == "HEAD" {
		result := sb.String()
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: result}},
		}, HTTPReqOutput{Result: result, StatusCode: resp.StatusCode}, nil
	}

	// Read response body
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReadBytes))
	if err != nil {
		return errorResult(redact(fmt.Sprintf("read response: %v", err)))
	}

	truncated := int64(len(body)) > maxRespBytes
	if profileRequest {
		body = []byte(redact(string(body)))
	}
	if int64(len(body)) > maxRespBytes {
		truncated = true
		cut := maxRespBytes
		// A split character would make valid text look binary below.
		for cut > maxRespBytes-utf8.UTFMax && !utf8.RuneStart(body[cut]) {
			cut--
		}
		body = body[:cut]
	}

	sb.WriteString("\n")

	// Show body if text-like, otherwise just report size
	if isBinaryContent(ct, body) {
		sb.WriteString(fmt.Sprintf("[Binary response: %d bytes, Content-Type: %s]", len(body), redact(ct)))
	} else {
		sb.WriteString(string(body))
	}

	if truncated {
		sb.WriteString(fmt.Sprintf("\n\n[Truncated: response exceeded %d KB; raise max_response_kb (max %d)]", maxResponseKB, maxMaxRespKB))
	}

	result := sb.String()
	if ssrfWarning != "" {
		result = ssrfWarning + "\n\n" + result
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: result}},
		IsError: resp.StatusCode >= 400,
	}, HTTPReqOutput{Result: result, StatusCode: resp.StatusCode}, nil
}

func routedDial(dial func(context.Context, string, string) (net.Conn, error), origin, ip string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		target := ip
		if !strings.EqualFold(host, origin) {
			target, _, err = common.CheckHostSSRF(ctx, host, common.GetAllowHTTPPrivate(), "http")
			if err != nil {
				return nil, fmt.Errorf("SSH-routed authentication host blocked or unresolved")
			}
		}
		return dial(ctx, "tcp", net.JoinHostPort(target, port))
	}
}

func Register(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{
		Name:        "httpreq",
		Description: `Send HTTP/WebDAV requests, search OpenAPI or Swagger specs, or open webhooks, SSE and WebSockets. Use stream_id for read, send and close. See tools/httpreq.`,
	}, Handle)
}

func prefixWarning(warning string, result *mcp.CallToolResult, out HTTPReqOutput, err error) (*mcp.CallToolResult, HTTPReqOutput, error) {
	if warning == "" {
		return result, out, err
	}
	text := result.Content[0].(*mcp.TextContent)
	text.Text = warning + "\n\n" + text.Text
	if out.Result != "" {
		out.Result = text.Text
	}
	return result, out, err
}

func errorResult(msg string) (*mcp.CallToolResult, HTTPReqOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}, HTTPReqOutput{}, nil
}

// isBinaryContent detects binary responses by checking Content-Type and
// whether the body contains valid UTF-8 text.
func isBinaryContent(ct string, body []byte) bool {
	ct = strings.ToLower(ct)
	if strings.HasPrefix(ct, "text/") {
		return false
	}
	if strings.Contains(ct, "json") || strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") || strings.Contains(ct, "yaml") {
		return false
	}
	if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "video/") {
		return true
	}
	// Unknown content type — check if body is valid UTF-8
	return !utf8.Valid(body)
}
