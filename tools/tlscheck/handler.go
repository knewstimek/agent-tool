package tlscheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultPort       = 443
	defaultTimeoutSec = 10
	maxTimeoutSec     = 30
)

type TLSCheckInput struct {
	Host       string `json:"host" jsonschema:"Hostname or IP address to check,required"`
	Port       int    `json:"port,omitempty" jsonschema:"Port number. Default: 443"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Connection timeout in seconds. Default: 10, Max: 30"`
}

type TLSCheckOutput struct {
	Result string `json:"result"`
}

func Handle(ctx context.Context, req *mcp.CallToolRequest, input TLSCheckInput) (*mcp.CallToolResult, TLSCheckOutput, error) {
	host := strings.TrimSpace(input.Host)
	if host == "" {
		return errorResult("host is required")
	}

	port := input.Port
	if port <= 0 {
		port = defaultPort
	}
	if port > 65535 {
		return errorResult(fmt.Sprintf("invalid port: %d (must be 1-65535)", port))
	}

	timeoutSec := input.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSec
	}
	if timeoutSec > maxTimeoutSec {
		return errorResult(fmt.Sprintf("timeout_sec exceeds maximum (%d)", maxTimeoutSec))
	}

	timeout := time.Duration(timeoutSec) * time.Second
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Block cloud metadata IPs — prevents using TLS check as an SSRF probe
	// against cloud metadata endpoints. Private/internal IPs are allowed
	// since checking internal services is a legitimate diagnostic use case.
	// Resolve once and dial those addresses so a rebinding DNS answer cannot
	// swap the target between the check and the connection.
	targets, err := resolveTLSHost(dialCtx, host)
	if err != nil {
		return errorResult(err.Error())
	}

	portStr := strconv.Itoa(port)
	displayAddr := net.JoinHostPort(host, portStr)
	tlsConfig := &tls.Config{
		// ServerName must be the original hostname for SNI (not the resolved IP)
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	conn, err := dialTLSAddresses(dialCtx, targets, portStr, tlsConfig)
	if err != nil {
		return errorResult(fmt.Sprintf("TLS connection failed to %s: %v", displayAddr, err))
	}
	defer conn.Close()

	state := conn.ConnectionState()

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("TLS Check: %s\n", displayAddr))
	sb.WriteString(fmt.Sprintf("TLS Version: %s\n", tlsVersionName(state.Version)))
	sb.WriteString(fmt.Sprintf("Cipher Suite: %s\n", tls.CipherSuiteName(state.CipherSuite)))

	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]

		sb.WriteString(fmt.Sprintf("\nCertificate:\n"))
		sb.WriteString(fmt.Sprintf("  Subject CN: %s\n", cert.Subject.CommonName))
		sb.WriteString(fmt.Sprintf("  Issuer CN:  %s\n", cert.Issuer.CommonName))
		sb.WriteString(fmt.Sprintf("  Not Before: %s\n", cert.NotBefore.UTC().Format(time.RFC3339)))
		sb.WriteString(fmt.Sprintf("  Not After:  %s\n", cert.NotAfter.UTC().Format(time.RFC3339)))

		daysUntilExpiry := int(time.Until(cert.NotAfter).Hours() / 24)
		if daysUntilExpiry < 0 {
			sb.WriteString(fmt.Sprintf("  Status:     EXPIRED (%d days ago)\n", -daysUntilExpiry))
		} else if daysUntilExpiry <= 30 {
			sb.WriteString(fmt.Sprintf("  Status:     EXPIRING SOON (%d days remaining)\n", daysUntilExpiry))
		} else {
			sb.WriteString(fmt.Sprintf("  Status:     Valid (%d days remaining)\n", daysUntilExpiry))
		}

		if len(cert.DNSNames) > 0 {
			sb.WriteString(fmt.Sprintf("  SANs:       %s\n", strings.Join(cert.DNSNames, ", ")))
		}
	} else {
		sb.WriteString("\nNo peer certificates received\n")
	}

	result := sb.String()
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: result}},
	}, TLSCheckOutput{Result: result}, nil
}

// Share the caller's deadline across addresses and preserve the requested SNI.
func dialTLSAddresses(ctx context.Context, targets []string, port string, cfg *tls.Config) (*tls.Conn, error) {
	dialer := tls.Dialer{Config: cfg}
	var lastErr error
	for i, ip := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt := ctx
		var cancel context.CancelFunc
		if end, ok := ctx.Deadline(); ok && i+1 < len(targets) {
			attempt, cancel = context.WithTimeout(ctx, time.Until(end)/time.Duration(len(targets)-i))
		}
		raw, err := dialer.DialContext(attempt, "tcp", net.JoinHostPort(ip, port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return raw.(*tls.Conn), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return nil, fmt.Errorf("no TLS addresses")
	}
	return nil, lastErr
}

// resolveTLSHost resolves host once and rejects any cloud metadata address.
func resolveTLSHost(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if common.IsCloudMetadataIP(ip) {
			return nil, fmt.Errorf("blocked: %s is a cloud metadata address", host)
		}
		return []string{ip.String()}, nil
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS resolution failed for %s: %v", host, err)
	}
	targets := make([]string, 0, len(ips))
	for _, ipStr := range ips {
		parsed := net.ParseIP(ipStr)
		if parsed == nil {
			continue
		}
		if common.IsCloudMetadataIP(parsed) {
			return nil, fmt.Errorf("blocked: %s resolves to cloud metadata address %s", host, ipStr)
		}
		targets = append(targets, parsed.String())
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	return targets, nil
}

// tlsVersionName returns a human-readable name for a TLS version constant.
func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", version)
	}
}

func errorResult(msg string) (*mcp.CallToolResult, TLSCheckOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}, TLSCheckOutput{}, nil
}
