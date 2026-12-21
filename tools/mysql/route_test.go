package mysql

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-tool/internal/vault"
	"golang.org/x/crypto/ssh"
)

// A minimal PostgreSQL peer reachable exclusively over a direct-tcpip channel.
func postgresFixture(ch ssh.Channel) {
	defer ch.Close()
	read := func() bool {
		var n uint32
		if binary.Read(ch, binary.BigEndian, &n) != nil || n < 4 || n > 65536 {
			return false
		}
		_, err := io.CopyN(io.Discard, ch, int64(n)-4)
		return err == nil
	}
	send := func(tag byte, payload string) {
		b := make([]byte, 5)
		b[0] = tag
		binary.BigEndian.PutUint32(b[1:], uint32(4+len(payload)))
		ch.Write(append(b, payload...))
	}
	if !read() {
		return
	}
	send('R', "\x00\x00\x00\x00")
	send('Z', "I")
	for i := 0; i < 2; i++ {
		var tag [1]byte
		if _, err := io.ReadFull(ch, tag[:]); err != nil || tag[0] != 'Q' || !read() {
			return
		}
		if i == 0 {
			send('I', "")
		} else {
			send('T', "\x00\x01value\x00"+strings.Repeat("\x00", 9)+"\x19\xff\xff\xff\xff\xff\xff\x00\x00")
			send('D', "\x00\x01\x00\x00\x00\x06routed")
			send('C', "SELECT 1\x00")
		}
		send('Z', "I")
	}
}

func TestQueryThroughSavedGateway(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "vault.sqlite"))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server, channels, requests, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		for next := range channels {
			if next.ChannelType() != "direct-tcpip" {
				next.Reject(ssh.UnknownChannelType, "unsupported")
				continue
			}
			ch, r, err := next.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(r)
			postgresFixture(ch)
		}
	}()
	put := func(kind, name string, c vault.Credentials, flags ...string) {
		file := filepath.Join(dir, "input.json")
		b, _ := json.Marshal(c)
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := vault.RunCLI(t.Context(), append([]string{"put", kind, name, "--input", file}, flags...)); err != nil {
			t.Fatal(err)
		}
	}
	put("ssh", "gateway", vault.Credentials{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "test", Password: "fixture", HostKeyCheck: "tofu"})
	tls := false
	put("postgres", "reports", vault.Credentials{Host: "127.0.0.1", Port: 1, Database: "reports", User: "test", Password: "fixture", TLS: &tls}, "--ssh-profile", "gateway")
	result, out, err := handleSQL(t.Context(), nil, SQLInput{ConnectionProfile: "reports", Query: "SELECT 'routed'", TimeoutSec: 5})
	if err != nil || result.IsError || !strings.Contains(out.Result, "routed") {
		t.Fatal(result.Content[0], err)
	}
}
