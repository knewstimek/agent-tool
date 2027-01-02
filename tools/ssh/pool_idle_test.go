package ssh

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	gossh "golang.org/x/crypto/ssh"
)

// idleConn records Close atomically: the idle timer closes it from another goroutine.
type idleConn struct {
	gossh.Conn
	closed atomic.Bool
}

func (c *idleConn) Close() error {
	c.closed.Store(true)
	return nil
}

func dialIdle(conn *idleConn) func() (*dialResult, error) {
	return func() (*dialResult, error) {
		return &dialResult{client: &gossh.Client{Conn: conn}}, nil
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (p *sessionPool) has(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.sessions[key]
	return ok
}

func TestIdleConnectionStaysOpenByDefault(t *testing.T) {
	p := &sessionPool{sessions: make(map[string]*sessionEntry)}
	conn := &idleConn{}
	if _, _, err := p.getOrCreate(nil, "k", dialIdle(conn)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if conn.closed.Load() || !p.has("k") {
		t.Fatal("unused connection was closed with no idle timeout set")
	}
}

func TestIdleTimeoutClosesUnusedConnection(t *testing.T) {
	p := &sessionPool{idle: 40 * time.Millisecond, sessions: make(map[string]*sessionEntry)}
	conn := &idleConn{}
	if _, _, err := p.getOrCreate(nil, "k", dialIdle(conn)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "idle close", conn.closed.Load)
	if p.has("k") {
		t.Fatal("closed connection is still pooled")
	}
}

func TestHeldConnectionSurvivesIdleTimeout(t *testing.T) {
	p := &sessionPool{idle: 40 * time.Millisecond, sessions: make(map[string]*sessionEntry)}
	conn := &idleConn{}
	client, _, err := p.getOrCreate(nil, "k", dialIdle(conn))
	if err != nil {
		t.Fatal(err)
	}
	release := p.hold(client)
	time.Sleep(200 * time.Millisecond)
	if conn.closed.Load() {
		t.Fatal("idle timeout closed a connection that is in use")
	}
	release()
	waitFor(t, "idle close after release", conn.closed.Load)
}

func TestEvictionSkipsBusyConnection(t *testing.T) {
	p := &sessionPool{sessions: make(map[string]*sessionEntry)}
	owner := &mcp.ServerSession{}
	conns := make([]*idleConn, maxSessions)
	clients := make([]*gossh.Client, maxSessions)
	for i := range conns {
		conns[i] = &idleConn{}
		client, _, err := p.getOrCreate(owner, fmt.Sprint(i), dialIdle(conns[i]))
		if err != nil {
			t.Fatal(err)
		}
		clients[i] = client
	}
	// "0" is the least recently used but busy, so "1" must be evicted instead.
	p.mu.Lock()
	p.sessions["0"].lastUsed = time.Now().Add(-2 * time.Hour)
	p.sessions["1"].lastUsed = time.Now().Add(-time.Hour)
	p.mu.Unlock()
	release := p.hold(clients[0])
	defer release()

	newConn := &idleConn{}
	if _, _, err := p.getOrCreate(owner, "new", dialIdle(newConn)); err != nil {
		t.Fatal(err)
	}
	if conns[0].closed.Load() || !conns[1].closed.Load() {
		t.Fatal("eviction closed a busy connection instead of the least recently used idle one")
	}
}

func TestSetIdleTimeoutAppliesToPooledConnections(t *testing.T) {
	const key = "idle-apply-test"
	conn := &idleConn{}
	if _, _, err := pool.getOrCreate(nil, key, dialIdle(conn)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		SetIdleTimeout(0)
		pool.remove(key)
	})
	pool.mu.Lock()
	pool.sessions[key].lastUsed = time.Now().Add(-time.Hour)
	pool.mu.Unlock()
	SetIdleTimeout(40 * time.Millisecond)
	waitFor(t, "idle close of an existing connection", conn.closed.Load)
}

// A running job keeps its connection in use after the starting call returns,
// so the idle timeout must not cut it off until the job finishes.
func TestRunningJobHoldsPooledConnection(t *testing.T) {
	fixture := newScriptSSHFixture(t, 0, true) // hold keeps the remote command running until cancelled
	const key = "job-hold-test"
	pool.mu.Lock()
	pool.sessions[key] = &sessionEntry{client: fixture.client, key: key, lastUsed: time.Now()}
	pool.mu.Unlock()
	t.Cleanup(func() {
		SetIdleTimeout(0)
		pool.remove(key)
	})
	SetIdleTimeout(40 * time.Millisecond)

	job, err := startSSHJobPreparedForContext(context.Background(), fixture.client, "true", 4096, "head_tail", nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if !pool.has(key) {
		t.Fatal("idle timeout removed a connection with a running job")
	}
	if err := job.Cancel(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled job did not finish")
	}
	waitFor(t, "idle close after the job finished", func() bool { return !pool.has(key) })
}
