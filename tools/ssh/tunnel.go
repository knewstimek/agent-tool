package ssh

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"agent-tool/common"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type tunnel struct {
	Mode     string    `json:"mode"`
	Port     int       `json:"listen_port"`
	Expires  time.Time `json:"expires_utc"`
	route    *Route
	listener net.Listener
	cancel   context.CancelFunc
	targets  map[string]string
}

var tunnels common.Leases[*tunnel]

func (t *tunnel) Close() error {
	t.cancel()
	t.route.Close()
	// SSH client shutdown releases remote listeners. Sending a second cancellation can hang.
	if t.Mode == "remote" {
		return nil
	}
	return t.listener.Close()
}

func tunnelOperation(ctx context.Context, op string, in SSHInput) (*mcp.CallToolResult, SSHOutput, error) {
	var data any
	switch op {
	case "tunnel_list":
		data = tunnels.List(ctx)
	case "tunnel_close":
		if !tunnels.Remove(ctx, in.TunnelID) {
			return errorResult("unknown tunnel_id")
		}
		data = map[string]string{"closed": in.TunnelID}
	case "tunnel_open":
		if in.ConnectionProfile == "" || in.ListenPort < 0 || in.ListenPort > 65535 || in.TTL < 0 || in.TTL > 86400 {
			return errorResult("supply an SSH connection_profile, valid listen_port and ttl_sec")
		}
		if in.TTL == 0 {
			in.TTL = 1800
		}
		seconds, ok := common.FlexInt(in.TimeoutSec)
		if !ok || seconds < 0 || seconds > maxTimeoutSec {
			return errorResult("invalid tunnel timeout_sec")
		}
		if seconds > 0 {
			var cancelOpen context.CancelFunc
			ctx, cancelOpen = context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
			defer cancelOpen()
		}
		targets, err := tunnelTargets(ctx, in.Mode, in.Targets)
		if err != nil {
			return errorResult(err.Error())
		}
		r, err := OpenRoute(ctx, in.ConnectionProfile)
		if err != nil {
			return errorResult(err.Error())
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(in.ListenPort))
		var listener net.Listener
		if in.Mode == "remote" {
			bindCtx, stopBind := context.WithTimeout(ctx, dialTimeout)
			stop := context.AfterFunc(bindCtx, func() { r.d.client.Close() })
			listener, err = r.d.client.Listen("tcp", addr)
			if !stop() && err == nil {
				err = bindCtx.Err()
			}
			stopBind()
		} else {
			listener, err = net.Listen("tcp", addr)
		}
		if err != nil {
			r.Close()
			return errorResult("cannot bind tunnel listener")
		}
		live, cancel := context.WithCancel(context.WithoutCancel(ctx))
		ttl := time.Duration(in.TTL) * time.Second
		t := &tunnel{Mode: in.Mode, Port: listener.Addr().(*net.TCPAddr).Port, Expires: time.Now().UTC().Add(ttl), listener: listener, route: r, targets: targets, cancel: cancel}
		id, err := tunnels.Add(ctx, t, ttl)
		if err != nil {
			t.Close()
			return errorResult(err.Error())
		}
		go func() { r.d.client.Wait(); tunnels.Remove(live, id) }()
		go func() { t.serve(live); tunnels.Remove(live, id) }()
		data = map[string]any{"tunnel_id": id, "listener": t}
	default:
		return errorResult("use tunnel_open, tunnel_list or tunnel_close")
	}
	raw, _ := json.Marshal(data)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, SSHOutput{Result: string(raw)}, nil
}

func tunnelTargets(ctx context.Context, mode string, items []string) (map[string]string, error) {
	if mode != "local" && mode != "remote" && mode != "dynamic" || len(items) == 0 || len(items) > 32 || mode != "dynamic" && len(items) != 1 {
		return nil, fmt.Errorf("local and remote require one target, dynamic requires 1 to 32 allowed targets")
	}
	out := map[string]string{}
	for _, target := range items {
		host, port, err := net.SplitHostPort(target)
		n, e := strconv.Atoi(port)
		if err != nil || e != nil || n < 1 || n > 65535 || host == "" {
			return nil, fmt.Errorf("expected host:port target")
		}
		ip, _, err := common.CheckHostSSRF(ctx, host, common.GetAllowSSHPrivate(), "ssh")
		if err != nil {
			return nil, fmt.Errorf("blocked or unresolved tunnel target")
		}
		out[net.JoinHostPort(strings.ToLower(host), strconv.Itoa(n))] = net.JoinHostPort(ip, strconv.Itoa(n))
	}
	return out, nil
}
func (t *tunnel) serve(ctx context.Context) {
	slots := make(chan struct{}, 32)
	for {
		c, err := t.listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); t.forward(ctx, c) }()
		default:
			c.Close()
		}
	}
}
func (t *tunnel) forward(ctx context.Context, c net.Conn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var addr string
	if t.Mode == "dynamic" {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		target, err := socksTarget(c)
		if err != nil {
			return
		}
		addr = t.targets[target]
		if addr == "" {
			socksReply(c, 2)
			return
		}
		c.SetDeadline(time.Time{})
	} else {
		for _, target := range t.targets {
			addr = target
		}
	}
	var route *Route
	if t.Mode != "remote" {
		route = t.route
	}
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	peer, err := route.DialContext(dialCtx, "tcp", addr)
	cancel()
	if err != nil {
		if t.Mode == "dynamic" {
			socksReply(c, 5)
		}
		return
	}
	defer peer.Close()
	if t.Mode == "dynamic" {
		socksReply(c, 0)
	}
	relay(ctx, peer, c)
}

// EOF from one side only ends that direction: a client may finish its request
// and keep receiving for as long as the response lasts.
func relay(ctx context.Context, a, b net.Conn) {
	done := make(chan struct{}, 2)
	copySide := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if w, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			w.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go copySide(a, b)
	go copySide(b, a)
	for range 2 {
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}
func (f *forwardConn) CloseWrite() error {
	if w, ok := f.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return f.Close()
}

func socksReply(c net.Conn, status byte) { c.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0}) }
func socksTarget(c net.Conn) (string, error) {
	var b [256]byte
	read := func(n int) bool { _, err := io.ReadFull(c, b[:n]); return err == nil }
	invalid := fmt.Errorf("invalid SOCKS5 CONNECT")
	if !read(2) || b[0] != 5 {
		return "", invalid
	}
	n := int(b[1])
	if !read(n) || !strings.ContainsRune(string(b[:n]), 0) {
		c.Write([]byte{5, 255})
		return "", invalid
	}
	c.Write([]byte{5, 0})
	if !read(4) || b[0] != 5 || b[1] != 1 || b[2] != 0 {
		socksReply(c, 7)
		return "", invalid
	}
	var host string
	switch b[3] {
	case 1:
		if !read(4) {
			return "", invalid
		}
		host = net.IP(b[:4]).String()
	case 4:
		if !read(16) {
			return "", invalid
		}
		host = net.IP(b[:16]).String()
	case 3:
		if !read(1) {
			return "", invalid
		}
		n = int(b[0])
		if !read(n) {
			return "", invalid
		}
		host = strings.ToLower(string(b[:n]))
	default:
		socksReply(c, 8)
		return "", invalid
	}
	if !read(2) {
		return "", invalid
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[:2])))), nil
}
