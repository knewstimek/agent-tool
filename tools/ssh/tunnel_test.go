package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"agent-tool/internal/vault"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

func testGateway(t *testing.T, silent bool, connect <-chan struct{}) chan net.Conn {
	t.Helper()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	file, _ := newVaultSSHFixture(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	reversed := make(chan net.Conn, 1)
	go func() {
		for {
			raw, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer raw.Close()
				srv, chans, reqs, e := gossh.NewServerConn(raw, cfg)
				if e != nil {
					return
				}
				defer srv.Close()
				go func() {
					for req := range reqs {
						if req.Type != "tcpip-forward" {
							req.Reply(false, nil)
							continue
						}
						req.Reply(true, gossh.Marshal(struct{ Port uint32 }{23456}))
						go func() {
							// Initiate the incoming connection after the client has registered its listener.
							<-connect
							ch, r, e := srv.OpenChannel("forwarded-tcpip", gossh.Marshal(struct {
								Addr   string
								Port   uint32
								From   string
								Source uint32
							}{"127.0.0.1", 23456, "127.0.0.1", 4321}))
							if e != nil {
								return
							}
							go gossh.DiscardRequests(r)
							a, b := net.Pipe()
							reversed <- a
							go func() { io.Copy(ch, b); ch.Close() }()
							go func() { io.Copy(b, ch); b.Close() }()
						}()
					}
				}()
				for next := range chans {
					if next.ChannelType() != "direct-tcpip" {
						next.Reject(gossh.UnknownChannelType, "unsupported")
						continue
					}
					ch, r, e := next.Accept()
					if e != nil {
						return
					}
					go gossh.DiscardRequests(r)
					go func() {
						defer ch.Close()
						if silent {
							io.Copy(io.Discard, ch)
						} else {
							io.Copy(ch, ch)
						}
					}()
				}
			}()
		}
	}()
	b, _ := json.Marshal(vault.Credentials{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "test", Password: "fixture", HostKeyCheck: "tofu"})
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.RunCLI(t.Context(), []string{"put", "ssh", "gateway", "--input", file}); err != nil {
		t.Fatal(err)
	}
	return reversed
}

func TestTunnelModes(t *testing.T) {
	connect := make(chan struct{})
	reversed := testGateway(t, false, connect)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, e := echo.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	target := echo.Addr().String()
	for _, mode := range []string{"local", "dynamic", "remote"} {
		t.Run(mode, func(t *testing.T) {
			r, out, err := Handle(t.Context(), nil, SSHInput{Operation: "tunnel_open", ConnectionProfile: "gateway", Mode: mode, Targets: []string{target}})
			if err != nil || r.IsError {
				t.Fatalf("open: %v %v", err, r.Content[0])
			}
			var info struct {
				ID       string `json:"tunnel_id"`
				Listener struct {
					Port int `json:"listen_port"`
				}
			}
			if err := json.Unmarshal([]byte(out.Result), &info); err != nil {
				t.Fatal(err)
			}
			defer func() {
				r, _, e := Handle(t.Context(), nil, SSHInput{Operation: "tunnel_close", TunnelID: info.ID})
				if e != nil || r.IsError {
					t.Error("close failed")
				}
			}()
			addr := fmt.Sprintf("127.0.0.1:%d", info.Listener.Port)
			var conn net.Conn
			switch mode {
			case "local":
				conn, err = net.DialTimeout("tcp", addr, time.Second)
			case "dynamic":
				d, e := proxy.SOCKS5("tcp", addr, nil, &net.Dialer{Timeout: time.Second})
				if e != nil {
					t.Fatal(e)
				}
				if denied, e := d.Dial("tcp", "127.0.0.1:1"); e == nil {
					denied.Close()
					t.Fatal("unexpected target allowed")
				}
				conn, err = d.Dial("tcp", target)
			case "remote":
				close(connect)
				select {
				case conn = <-reversed:
				case <-time.After(3 * time.Second):
					t.Fatal("remote accept failed")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = conn.Write([]byte("abc")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 3)
			if _, err = io.ReadFull(conn, b); err != nil || string(b) != "abc" {
				t.Fatal("echo failed", err)
			}
		})
	}
}

func TestRouteHandshakeDeadline(t *testing.T) {
	file, _ := newVaultSSHFixture(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	b, _ := json.Marshal(vault.Credentials{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "test", Password: "fixture", HostKeyCheck: "tofu"})
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := vault.RunCLI(t.Context(), []string{"put", "ssh", "silent", "--input", file}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := OpenRoute(ctx, "silent"); done <- err }()
	l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case err := <-done:
		if err != context.DeadlineExceeded {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSH handshake outlived deadline")
	}
}

func TestJumpHandshakeDeadline(t *testing.T) {
	testGateway(t, true, nil)
	c, err := vault.Resolve(t.Context(), vault.SSH, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	in := SSHInput{Host: "127.0.0.1", PortInt: 22, User: c.User, Password: c.Password, JumpHost: c.Host, JumpPortInt: c.Port, JumpUser: c.User, JumpPassword: c.Password, HostKeyCheck: "tofu"}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := dial(ctx, in, in.Host, c.Host); done <- err }()
	select {
	case err := <-done:
		if err == nil || ctx.Err() != context.DeadlineExceeded {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("jump handshake outlived deadline")
	}
}
