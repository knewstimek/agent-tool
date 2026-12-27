package common

import "testing"

func TestScanSensitiveDataDetectsPrivateKeyArmors(t *testing.T) {
	for _, armored := range []string{
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOY...",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF...",
	} {
		if got := ScanSensitiveData(armored); len(got) != 1 || got[0].PatternName != "PEM Private Key" {
			t.Errorf("private key armor was not detected: %q", armored)
		}
	}
	for _, safe := range []string{
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQEN...",
		"-----BEGIN CERTIFICATE-----\nMIIB...",
		"no secrets here",
	} {
		if got := ScanSensitiveData(safe); len(got) > 0 {
			t.Errorf("false positive for %q: %v", safe, got)
		}
	}
}
