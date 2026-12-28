package ssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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

func startHostKeyServer(t *testing.T, offerEd25519 bool) (int, gossh.PublicKey) {
	t.Helper()
	serverCfg := &gossh.ServerConfig{NoClientAuth: true}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := gossh.NewSignerFromKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg.AddHostKey(other)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if offerEd25519 {
		serverCfg.AddHostKey(signer)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("server did not stop")
		}
	})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(2 * time.Second))
		srv, _, _, err := gossh.NewServerConn(raw, serverCfg)
		if err == nil {
			defer srv.Close()
			srv.Wait()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, signer.PublicKey()
}

func TestKnownHostKeyNegotiation(t *testing.T) {
	for _, mode := range []string{"strict", "tofu"} {
		for _, path := range []string{"direct", "jump", "changed"} {
			t.Run(mode+"/"+path, func(t *testing.T) {
				isolatedKnownHostsHome(t)
				// For a changed host only the unrecorded ECDSA key remains.
				port, key := startHostKeyServer(t, path != "changed")
				addr := formatAddr("localhost", port)
				kh, err := defaultKnownHostsPath()
				if err != nil {
					t.Fatal(err)
				}
				if err := appendKnownHost(kh, addr, key); err != nil {
					t.Fatal(err)
				}
				input := SSHInput{Host: "localhost", Port: port, User: "test", Password: "fixture", HostKeyCheck: mode}
				if err := validateInput(&input); err != nil {
					t.Fatal(err)
				}
				if path == "jump" {
					input.JumpHost, input.JumpPortInt, input.JumpUser, input.JumpPassword = input.Host, port, input.User, input.Password
					client, agent, err := dialJumpHost(t.Context(), input, "127.0.0.1")
					if agent != nil {
						defer agent.Close()
					}
					if err != nil {
						t.Fatal(err)
					}
					client.Close()
					return
				}
				result, err := dial(t.Context(), input, "127.0.0.1", "")
				if err == nil {
					result.client.Close()
					if result.agentConn != nil {
						result.agentConn.Close()
					}
				}
				if path == "changed" {
					if err == nil || !(strings.Contains(err.Error(), "key mismatch") || strings.Contains(err.Error(), "HOST KEY CHANGED")) {
						t.Fatalf("expected changed key rejection, got %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestDialRecordsRequestedHostnameInKnownHosts(t *testing.T) {
	home := isolatedKnownHostsHome(t)
	port, _ := startHostKeyServer(t, true)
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
