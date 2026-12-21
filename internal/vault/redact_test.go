package vault

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

func TestErrorTextKeepsCauseAndHidesProfile(t *testing.T) {
	c := Credentials{Host: "db.internal", Password: "s3cret", Brokers: "node1.internal:9093, node2.internal:9094"}
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 27017}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("no such queue"), "no such queue"},
		{fmt.Errorf("dial: %w", &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: errors.New("refused")}), "refused"},
		{errors.New("db.internal (192.0.2.10) rejected s3cret"), "[redacted] ([redacted]) rejected [redacted]"},
		{errors.New("lookup node2.internal failed"), "lookup [redacted] failed"},
	} {
		if got := c.ErrorText(tc.err, "192.0.2.10"); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
