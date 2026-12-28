package ssh

import (
	"crypto/fips140"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// knownHostsMu serializes writes to known_hosts to prevent concurrent
// TOFU callbacks from corrupting the file.
var knownHostsMu sync.Mutex

// buildHostKeyCallback uses the same known_hosts snapshot for negotiation and verification.
func buildHostKeyCallback(mode, address string) (gossh.HostKeyCallback, []string, error) {
	if mode == "none" {
		return gossh.InsecureIgnoreHostKey(), nil, nil
	}
	path, err := defaultKnownHostsPath()
	if err != nil {
		return nil, nil, err
	}
	check, err := knownhosts.New(path)
	if os.IsNotExist(err) {
		if mode != "tofu" {
			return nil, nil, fmt.Errorf("known_hosts file not found at %s. Use host_key_check=tofu for first connection", path)
		}
		check = nil
	} else if err != nil {
		return nil, nil, err
	}
	var algorithms []string
	if check != nil {
		algorithms = knownHostAlgorithms(check, address)
	}
	if mode != "tofu" {
		return check, algorithms, nil
	}
	return func(hostname string, remote net.Addr, key gossh.PublicKey) error {
		if check != nil {
			err := check(hostname, remote, key)
			if err == nil {
				return nil
			}
			var keyErr *knownhosts.KeyError
			if !errors.As(err, &keyErr) {
				return fmt.Errorf("host key verification failed for %s: %w", hostname, err)
			}
			if len(keyErr.Want) > 0 {
				return fmt.Errorf("HOST KEY CHANGED for %s — possible man-in-the-middle attack. Remove the old key from %s to proceed", hostname, path)
			}
		}
		return appendKnownHost(path, hostname, key)
	}, algorithms, nil
}

// An empty wire encoding cannot match a real key. Only probe the read-only
// knownhosts callback, never the TOFU wrapper that records unknown hosts.
type hostKeyProbe struct{ gossh.PublicKey }

func (hostKeyProbe) Marshal() []byte { return nil }
func (hostKeyProbe) Type() string    { return "probe" }

func knownHostAlgorithms(check gossh.HostKeyCallback, address string) []string {
	var mismatch *knownhosts.KeyError
	if !errors.As(check(address, &net.TCPAddr{}, hostKeyProbe{}), &mismatch) || len(mismatch.Want) == 0 {
		return nil
	}
	known := make(map[string]bool)
	for _, entry := range mismatch.Want {
		known[entry.Key.Type()] = true
	}
	if known[gossh.KeyAlgoRSA] {
		known[gossh.KeyAlgoRSASHA256] = true
		known[gossh.KeyAlgoRSASHA512] = true
	}
	// Keep certificate negotiation ahead of raw keys: Want includes CA entries.
	// Include the legacy RSA variants offered by x/crypto/ssh by default.
	algos := gossh.SupportedAlgorithms().HostKeys
	if !fips140.Enabled() {
		algos = append(algos, gossh.CertAlgoRSAv01, gossh.KeyAlgoRSA)
	}
	var certs, preferred, fallback []string
	for _, algo := range algos {
		switch {
		case strings.Contains(algo, "-cert-"):
			certs = append(certs, algo)
		case known[algo]:
			preferred = append(preferred, algo)
		default:
			fallback = append(fallback, algo)
		}
	}
	return slices.Concat(certs, preferred, fallback)
}

// defaultKnownHostsPath returns ~/.ssh/known_hosts.
func defaultKnownHostsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory for known_hosts: %w", err)
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

// appendKnownHost adds a host key entry to the known_hosts file.
// Uses a mutex to serialize concurrent writes from TOFU callbacks.
func appendKnownHost(path string, hostname string, key gossh.PublicKey) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create .ssh directory: %w", err)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("failed to open known_hosts: %w", err)
	}
	defer f.Close()

	line := knownhosts.Line([]string{hostname}, key)
	_, err = fmt.Fprintln(f, line)
	return err
}
