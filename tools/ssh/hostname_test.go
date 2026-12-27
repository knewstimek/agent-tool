package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestDialRecordsRequestedHostnameInKnownHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverSigner, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := &gossh.ServerConfig{NoClientAuth: true}
	serverCfg.AddHostKey(serverSigner)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		srv, chans, reqs, err := gossh.NewServerConn(raw, serverCfg)
		if err != nil {
			return
		}
		go gossh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				ch.Reject(gossh.UnknownChannelType, "test")
			}
		}()
		srv.Wait()
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	in := SSHInput{Host: "localhost", Port: port, User: "test", Password: "fixture", HostKeyCheck: "tofu", UseAgent: false}
	if err := validateInput(&in); err != nil {
		t.Fatal(err)
	}
	result, err := dial(t.Context(), in, "127.0.0.1", "")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	result.client.Close()
	if result.agentConn != nil {
		result.agentConn.Close()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("test SSH server did not shut down")
	}
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	hostPort := fmt.Sprintf("[localhost]:%d", port)
	if !strings.Contains(string(data), hostPort) {
		t.Fatalf("known_hosts = %q, want %q", data, hostPort)
	}
	if strings.Contains(string(data), "127.0.0.1") {
		t.Fatalf("known_hosts stored the resolved IP instead of the hostname: %q", data)
	}
}
