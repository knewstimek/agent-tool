package sshkey

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sshtool "agent-tool/tools/ssh"

	gossh "golang.org/x/crypto/ssh"
)

func TestGenerate(t *testing.T) {
	for _, tc := range []struct{ keyType, format, passphrase, algorithm string }{
		{"", "", "", "ssh-ed25519"},
		{"ed25519", "ppk", "secret-phrase", "ssh-ed25519"},
		{"ed25519", "openssh", "secret-phrase", "ssh-ed25519"},
		{"rsa", "pem", "", "ssh-rsa"},
	} {
		path := filepath.Join(t.TempDir(), "new", "key")
		result, out, err := Handle(t.Context(), nil, Input{Operation: "generate", OutputPath: path, KeyType: tc.keyType,
			OutputFormat: tc.format, OutputPassphrase: tc.passphrase, Comment: "deploy\nssh-rsa injected"})
		if tc.format == "ppk" {
			// PPK rejects line breaks in comments.
			result, out, err = Handle(t.Context(), nil, Input{Operation: "generate", OutputPath: path, KeyType: tc.keyType,
				OutputFormat: tc.format, OutputPassphrase: tc.passphrase, Comment: "deploy"})
		}
		if err != nil || result.IsError {
			t.Fatalf("%+v: %s %v", tc, out.Result, err)
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		key, err := sshtool.ParseRawPrivateKey(saved, tc.passphrase)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		signer, err := gossh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		public, _, _, rest, err := gossh.ParseAuthorizedKey([]byte(out.PublicKey))
		if err != nil || len(rest) != 0 || strings.Contains(out.PublicKey, "\n") {
			t.Fatalf("%+v: public_key %q: %v", tc, out.PublicKey, err)
		}
		if !bytes.Equal(public.Marshal(), signer.PublicKey().Marshal()) || out.Algorithm != tc.algorithm {
			t.Errorf("%+v: public key does not belong to the saved key", tc)
		}
		if strings.Contains(out.Result, "PRIVATE KEY") || strings.Contains(out.Result, "secret-phrase") {
			t.Errorf("%+v: result exposes a secret", tc)
		}
	}
}

func TestGenerateNeverReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, _, _ := Handle(t.Context(), nil, Input{Operation: "generate", OutputPath: path, Overwrite: true})
	if data, _ := os.ReadFile(path); !result.IsError || string(data) != "existing" {
		t.Fatalf("existing key replaced: %q", data)
	}
	for _, input := range []Input{
		{Operation: "generate", OutputPath: path + "2", KeyType: "dsa"},
		{Operation: "generate", OutputPath: path + "2", OutputFormat: "pem", OutputPassphrase: "x"},
		{Operation: "generate", OutputPath: path + "2", InputPath: path},
	} {
		if result, _, _ := Handle(t.Context(), nil, input); !result.IsError {
			t.Errorf("accepted %+v", input)
		}
		if _, err := os.Stat(path + "2"); err == nil {
			t.Errorf("failed call left a file: %+v", input)
		}
	}
}
