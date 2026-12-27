package common

import (
	"net"
	"testing"
)

func TestCheckHostSSRFPolicy(t *testing.T) {
	for _, tc := range []struct {
		host         string
		allowPrivate bool
		blocked      bool
	}{
		{"10.0.0.1", true, false},
		{"10.0.0.1", false, true},
		{"169.254.169.254", true, true},
		{"100.100.100.200", true, true},
		{"100.64.0.1", true, false},
		{"100.64.0.1", false, true},
		{"0.0.0.1", false, true},
		{"8.8.8.8", false, false},
	} {
		ip, err := CheckHostSSRF(t.Context(), tc.host, tc.allowPrivate, "ssh")
		if (err != nil) != tc.blocked || ip != tc.host {
			t.Errorf("%s allow=%v: ip=%q err=%v", tc.host, tc.allowPrivate, ip, err)
		}
	}
}

func TestIsPrivateIPIncludesSharedAddressSpace(t *testing.T) {
	for _, s := range []string{"100.64.0.1", "100.127.255.254", "0.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "::1", "fc00::1", "fe80::1"} {
		if !IsPrivateIP(net.ParseIP(s)) {
			t.Errorf("%s should be private", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsPrivateIP(net.ParseIP(s)) {
			t.Errorf("%s should be public", s)
		}
	}
}
