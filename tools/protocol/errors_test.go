package protocol

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-tool/internal/vault"
	"github.com/eclipse/paho.golang/packets"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBrokerErrorNamesCause(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		packets.ReadPacket(c)
		// CONNACK, reason 0x86 (bad user name or password).
		c.Write([]byte{0x20, 3, 0, 0x86, 0})
		packets.ReadPacket(c)
	}()
	dir := t.TempDir()
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "v.sqlite"))
	off := false
	raw, _ := json.Marshal(vault.Credentials{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "fixture-user", Password: "fixture-pass", TLS: &off})
	file := filepath.Join(dir, "in.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.RunCLI(t.Context(), []string{"put", "mqtt", "events", "--input", file}); err != nil {
		t.Fatal(err)
	}
	call := func() string {
		r, _, err := handleBroker(t.Context(), nil, BrokerInput{ProfileKind: "mqtt", ConnectionProfile: "events", Operation: "publish", Topic: "a", Payload: "x", Timeout: 3})
		if err != nil || !r.IsError {
			t.Fatal("expected an error result", err)
		}
		text := r.Content[0].(*mcp.TextContent).Text
		if strings.Contains(text, "127.0.0.1") || strings.Contains(text, "fixture-") {
			t.Fatal("profile details exposed:", text)
		}
		return text
	}
	if text := call(); !strings.Contains(strings.ToLower(text), "password") && !strings.Contains(text, "134") {
		t.Fatal("rejection reason missing:", text)
	}
	l.Close()
	if text := call(); !strings.HasPrefix(text, "broker connection failed: ") {
		t.Fatal(text)
	}
}
