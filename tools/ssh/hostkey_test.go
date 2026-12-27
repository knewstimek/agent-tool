package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func testPublicKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

func isolatedKnownHostsHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func TestTOFURejectsRevokedHostKey(t *testing.T) {
	home := isolatedKnownHostsHome(t)
	key := testPublicKey(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	line := "@revoked * " + strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	callback, err := buildHostKeyCallback("tofu")
	if err != nil {
		t.Fatal(err)
	}
	err = callback("example.com:22", &net.TCPAddr{IP: net.ParseIP("203.0.113.5"), Port: 22}, key)
	var revoked *knownhosts.RevokedError
	if !errors.As(err, &revoked) {
		t.Fatalf("revoked host key was accepted: %v", err)
	}
	data, readErr := os.ReadFile(filepath.Join(sshDir, "known_hosts"))
	if readErr != nil || string(data) != line+"\n" {
		t.Fatalf("unexpected known_hosts change: %v", readErr)
	}
}

func TestTOFUAddsUnknownHostAndRejectsChangedKey(t *testing.T) {
	home := isolatedKnownHostsHome(t)
	callback, err := buildHostKeyCallback("tofu")
	if err != nil {
		t.Fatal(err)
	}
	addr := "new.example.com:2222"
	first, second := testPublicKey(t), testPublicKey(t)
	if err := callback(addr, &net.TCPAddr{}, first); err != nil {
		t.Fatalf("first use was rejected: %v", err)
	}
	callback, err = buildHostKeyCallback("tofu")
	if err != nil {
		t.Fatal(err)
	}
	if err := callback(addr, &net.TCPAddr{}, first); err != nil {
		t.Fatalf("known host was rejected: %v", err)
	}
	if err := callback(addr, &net.TCPAddr{}, second); err == nil || !strings.Contains(err.Error(), "HOST KEY CHANGED") {
		t.Fatalf("changed host key was accepted: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil || !strings.Contains(string(data), "[new.example.com]:2222") {
		t.Fatalf("known_hosts did not record host: %q (%v)", data, err)
	}
}
