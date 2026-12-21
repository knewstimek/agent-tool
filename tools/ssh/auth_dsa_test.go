package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

func TestDSAKeyNamesReplacement(t *testing.T) {
	openssh := append([]byte("openssh-key-v1\x00"), gossh.Marshal(struct {
		Cipher, KDF, Options string
		Count                uint32
		Public               []byte
	}{"aes256-ctr", "bcrypt", "", 1, gossh.Marshal(struct{ Type, P string }{"ssh-dss", "\x00\x81"})})...)
	for name, key := range map[string]string{
		"pem":     string(pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte{0x30}})),
		"openssh": string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: openssh})),
		"ppk":     "PuTTY-User-Key-File-3: ssh-dss\r\nEncryption: aes256-cbc\r\n",
	} {
		if _, err := ParseRawPrivateKey([]byte(key), ""); err == nil || !strings.Contains(err.Error(), "ssh-keygen -t ed25519") {
			t.Errorf("%s: %v", name, err)
		}
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := gossh.MarshalPrivateKey(key, "ssh-dss")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRawPrivateKey(pem.EncodeToMemory(block), ""); err != nil {
		t.Errorf("Ed25519 key with the comment ssh-dss: %v", err)
	}
}
