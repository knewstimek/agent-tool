package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func resultText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	content, _ := res.Content[0].(*mcp.TextContent)
	if content == nil {
		return ""
	}
	return content.Text
}

func TestTLSMetadataCheckUsesResolvedTargets(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "100.100.100.200"} {
		res, _, err := Handle(t.Context(), nil, TLSCheckInput{Host: host})
		if err != nil || res == nil || !res.IsError || !strings.Contains(resultText(res), "cloud metadata") {
			t.Errorf("%s: result=%q err=%v", host, resultText(res), err)
		}
	}
	targets, err := resolveTLSHost(t.Context(), "127.0.0.1")
	if err != nil || len(targets) != 1 || targets[0] != "127.0.0.1" {
		t.Fatalf("literal address resolution: %v %v", targets, err)
	}
}

func TestDialTLSAddresses(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12}
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := dialTLSAddresses(ctx, []string{"::1", host}, port, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().ServerName; got != cfg.ServerName {
		t.Fatalf("SNI = %q", got)
	}
	cancel()
	if _, err := dialTLSAddresses(ctx, []string{host}, port, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial: %v", err)
	}
}
