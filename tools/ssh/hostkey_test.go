package ssh

import (
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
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

func TestKnownHostAlgorithmOrder(t *testing.T) {
	isolatedKnownHostsHome(t)
	path, err := defaultKnownHostsPath()
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := gossh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := appendKnownHost(path, "example.com:22", pub); err != nil {
		t.Fatal(err)
	}
	_, algos, err := buildHostKeyCallback("strict", "example.com:22")
	if err != nil {
		t.Fatal(err)
	}
	first := slices.Index(algos, gossh.KeyAlgoRSASHA256)
	if first <= 0 {
		t.Fatalf("missing certificates or RSA: %v", algos)
	}
	for i, algo := range algos {
		if strings.Contains(algo, "-cert-") != (i < first) {
			t.Fatalf("certificates must come first: %v", algos)
		}
	}
	want := []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512}
	if !fips140.Enabled() {
		want = append(want, gossh.KeyAlgoRSA)
	}
	if !slices.Equal(algos[first:min(first+len(want), len(algos))], want) || !slices.Contains(algos, gossh.KeyAlgoED25519) {
		t.Fatalf("unexpected RSA preference or missing fallback: %v", algos)
	}
	_, algos, err = buildHostKeyCallback("tofu", "example.com:2222")
	if err != nil || algos != nil {
		t.Fatalf("unknown port should use defaults: %v, %v", algos, err)
	}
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
	callback, _, err := buildHostKeyCallback("tofu", "example.com:22")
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
	callback, _, err := buildHostKeyCallback("tofu", "new.example.com:2222")
	if err != nil {
		t.Fatal(err)
	}
	addr := "new.example.com:2222"
	first, second := testPublicKey(t), testPublicKey(t)
	if err := callback(addr, &net.TCPAddr{}, first); err != nil {
		t.Fatalf("first use was rejected: %v", err)
	}
	callback, _, err = buildHostKeyCallback("tofu", addr)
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
