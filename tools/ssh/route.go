package ssh

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"agent-tool/common"
)

// Route holds a dedicated SSH connection for the lifetime of one caller.
type Route struct{ d *dialResult }

func OpenRoute(ctx context.Context, name string) (*Route, error) {
	if name == "" {
		return nil, nil
	}
	profile, err := loadConnectionProfile(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("SSH profile unavailable")
	}
	var in SSHInput
	applyProfileDefaults(&in, profile)
	if validateInput(&in) != nil || in.HostKeyCheck == "none" {
		return nil, fmt.Errorf("invalid SSH profile or host verification")
	}
	ip, _, err := common.CheckHostSSRF(ctx, in.Host, common.GetAllowSSHPrivate(), "ssh")
	if err != nil {
		return nil, fmt.Errorf("SSH host blocked or unresolved")
	}
	jump := ""
	if in.JumpHost != "" {
		jump, _, err = common.CheckHostSSRF(ctx, in.JumpHost, common.GetAllowSSHPrivate(), "ssh")
		if err != nil {
			return nil, fmt.Errorf("SSH jump host blocked or unresolved")
		}
	}
	d, err := dial(ctx, in, ip, jump)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("SSH connection failed; check profile and host key")
	}
	return &Route{d}, nil
}

func (r *Route) Close() {
	if r != nil {
		(&sessionEntry{client: r.d.client, agentConn: r.d.agentConn, jumpCleanup: r.d.jumpCleanup}).close()
	}
}

func SelectRoute(explicit, saved string) (string, error) {
	if saved != "" && explicit != "" && saved != explicit {
		return "", fmt.Errorf("ssh_profile conflicts with saved route")
	}
	if saved != "" {
		return saved, nil
	}
	if explicit != "" && strings.TrimSpace(explicit) == "" {
		return "", fmt.Errorf("invalid ssh_profile")
	}
	return explicit, nil
}

type routeKey struct{}

func WithRoute(ctx context.Context, name string) (context.Context, func(), error) {
	r, err := OpenRoute(ctx, name)
	if err != nil {
		return ctx, nil, err
	}
	if r != nil {
		ctx = context.WithValue(ctx, routeKey{}, r)
	}
	return ctx, r.Close, nil
}
func CurrentRoute(ctx context.Context) *Route { r, _ := ctx.Value(routeKey{}).(*Route); return r }

func (r *Route) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if r == nil {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || network != "tcp" {
		return nil, fmt.Errorf("SSH route requires a validated TCP address")
	}
	if _, _, err := common.CheckHostSSRF(ctx, host, common.GetAllowSSHPrivate(), "ssh"); err != nil {
		return nil, err
	}
	conn, err := r.d.client.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("SSH forwarding failed")
	}
	return &forwardConn{Conn: conn}, nil
}

// SSH channels lack deadlines. Expire the channel so database drivers can discard it.
type forwardConn struct {
	net.Conn
	mu          sync.Mutex
	read, write *time.Timer
	closed      bool
}

func (f *forwardConn) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	if f.read != nil {
		f.read.Stop()
	}
	if f.write != nil {
		f.write.Stop()
	}
	f.mu.Unlock()
	return f.Conn.Close()
}
func (f *forwardConn) deadline(timer **time.Timer, t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return net.ErrClosed
	}
	if *timer != nil {
		(*timer).Stop()
	}
	if !t.IsZero() {
		*timer = time.AfterFunc(time.Until(t), func() { f.Close() })
	}
	return nil
}
func (f *forwardConn) SetReadDeadline(t time.Time) error  { return f.deadline(&f.read, t) }
func (f *forwardConn) SetWriteDeadline(t time.Time) error { return f.deadline(&f.write, t) }
func (f *forwardConn) SetDeadline(t time.Time) error {
	if err := f.SetReadDeadline(t); err != nil {
		return err
	}
	return f.SetWriteDeadline(t)
}
