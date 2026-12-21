package common

import "testing"

func TestCheckHostSSRFPolicy(t *testing.T) {
	for _, tc := range []struct {
		host         string
		allowPrivate bool
		blocked      bool
	}{
		{"10.0.0.1", true, false},
		{"10.0.0.1", false, true},
		{"169.254.169.254", true, true},
		{"8.8.8.8", false, false},
	} {
		ip, err := CheckHostSSRF(t.Context(), tc.host, tc.allowPrivate, "ssh")
		if (err != nil) != tc.blocked || ip != tc.host {
			t.Errorf("%s allow=%v: ip=%q err=%v", tc.host, tc.allowPrivate, ip, err)
		}
	}
}
