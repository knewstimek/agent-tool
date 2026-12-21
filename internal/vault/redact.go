package vault

import (
	"errors"
	"net"
	"strings"
)

// ErrorText describes a failed profile connection or command without exposing
// what the profile keeps private. hidden adds caller-known values such as the
// resolved IP.
func (c Credentials) ErrorText(err error, hidden ...string) string {
	// OpError prints the local and remote addresses around the actual cause.
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		err = op.Err
	}
	text := err.Error()
	hidden = append(hidden, c.Password, c.Host, c.User)
	for _, broker := range strings.Split(c.Brokers, ",") {
		if host, _, e := net.SplitHostPort(strings.TrimSpace(broker)); e == nil {
			hidden = append(hidden, host)
		}
	}
	for _, v := range hidden {
		if v != "" {
			text = strings.ReplaceAll(text, v, "[redacted]")
		}
	}
	return text
}
