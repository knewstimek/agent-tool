package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	gossh "golang.org/x/crypto/ssh"
)

// maxSessions caps pooled connections per process. At the cap, the least
// recently used connection that nothing is using is evicted.
const maxSessions = 20

type sessionEntry struct {
	client      *gossh.Client
	agentConn   net.Conn // SSH agent socket; nil if not used
	jumpCleanup func()   // closes jump host resources; nil if no proxy
	key         string
	createdAt   time.Time
	lastUsed    time.Time
	owner       *mcp.ServerSession
	// busy counts operations (commands, jobs, transfers) using client, guarded
	// by sessionPool.mu. A busy entry is never idle-closed or evicted.
	busy      int
	idleTimer *time.Timer // nil until an idle timeout is set
}

// close releases all resources held by this session entry.
func (e *sessionEntry) close() {
	if e.idleTimer != nil {
		e.idleTimer.Stop()
	}
	e.client.Close()
	if e.agentConn != nil {
		e.agentConn.Close()
	}
	if e.jumpCleanup != nil {
		e.jumpCleanup()
	}
}

// dialResult holds the result of a dial operation for pool insertion.
type dialResult struct {
	client      *gossh.Client
	agentConn   net.Conn // SSH agent socket; nil if not used
	jumpCleanup func()   // closes jump host client + its agent conn; nil if no proxy
}

type sessionPool struct {
	mu       sync.Mutex
	idle     time.Duration // zero keeps unused connections open
	sessions map[string]*sessionEntry
}

var pool = &sessionPool{
	sessions: make(map[string]*sessionEntry),
}

// sessionKey includes every connection-semantic option. Secrets are hashed so
// pool bookkeeping and diagnostics never retain them in plaintext.
func sessionKey(input SSHInput) string {
	identity := fmt.Sprintf("%s\x00%s\x00%v\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%p",
		input.Password, input.KeyFile, input.UseAgent, input.Passphrase, input.HostKeyCheck,
		input.JumpHost, input.JumpPortInt, input.JumpUser, input.JumpPassword,
		input.JumpKeyFile, input.JumpPassphrase, input.requestSession)
	if input.vaultName != "" {
		identity += fmt.Sprintf("\x00%q\x00%x\x00%x", input.vaultName, sha256.Sum256([]byte(input.privateKey)), sha256.Sum256([]byte(input.jumpPrivateKey)))
	}
	sum := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("%s:%d:%s:%s", input.Host, input.PortInt, input.User, hex.EncodeToString(sum[:]))
}

// getOrCreate returns an existing session or creates a new one using dialFn.
// dialFn is called WITHOUT holding the pool mutex to avoid blocking other
// operations during network I/O (up to 10s dial timeout). A double-check
// pattern prevents duplicate connections when concurrent goroutines dial
// the same host.
func (p *sessionPool) getOrCreate(owner *mcp.ServerSession, key string, dialFn func() (*dialResult, error)) (*gossh.Client, bool, error) {
	p.mu.Lock()

	// Check existing session
	if entry, ok := p.sessions[key]; ok {
		client := entry.client
		// Touch before the keepalive so the idle timer cannot close a connection
		// that is being reused.
		p.touchLocked(entry)
		p.mu.Unlock()

		// Keepalive check WITHOUT holding the lock — prevents a slow or
		// half-open connection from blocking the entire session pool.
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		if err == nil {
			p.mu.Lock()
			// Re-verify entry wasn't replaced/removed while unlocked.
			// If another goroutine closed this client, we must not return it.
			if e, ok := p.sessions[key]; ok && e.client == client {
				p.mu.Unlock()
				return client, false, nil
			}
			p.mu.Unlock()
			// Entry was replaced/removed — fall through to dial new connection
		}

		// Connection dead — clean up under lock
		p.mu.Lock()
		if e, ok := p.sessions[key]; ok && e.client == client {
			e.close()
			delete(p.sessions, key)
		}
		p.mu.Unlock()
	} else {
		p.mu.Unlock()
	}

	// Dial WITHOUT holding the lock — avoids blocking the entire pool
	// during network I/O (can take up to dialTimeout = 10s).
	dr, err := dialFn()
	if err != nil {
		return nil, false, err
	}

	// Re-acquire lock and double-check: another goroutine may have created
	// a session for the same key while we were dialing.
	p.mu.Lock()
	defer p.mu.Unlock()

	if entry, ok := p.sessions[key]; ok {
		// Another goroutine won the race — discard our connection
		dr.client.Close()
		if dr.agentConn != nil {
			dr.agentConn.Close()
		}
		if dr.jumpCleanup != nil {
			dr.jumpCleanup()
		}
		p.touchLocked(entry)
		return entry.client, false, nil
	}

	// Re-check capacity — other goroutines may have inserted while we dialed
	if len(p.sessions) >= maxSessions {
		if !p.evictOldestLocked(owner) {
			discarded := sessionEntry{client: dr.client, agentConn: dr.agentConn, jumpCleanup: dr.jumpCleanup}
			discarded.close()
			return nil, false, fmt.Errorf("SSH connection capacity reached; disconnect an owned connection, or wait for its running command, job or transfer to finish, then retry")
		}
	}

	now := time.Now()
	entry := &sessionEntry{
		client:      dr.client,
		agentConn:   dr.agentConn,
		jumpCleanup: dr.jumpCleanup,
		key:         key,
		createdAt:   now,
		lastUsed:    now,
		owner:       owner,
	}
	p.sessions[key] = entry
	p.armIdleLocked(entry)

	return dr.client, true, nil
}

// remove closes and removes a session by key.
// Returns true if a session was found and removed.
func (p *sessionPool) remove(key string) bool {
	return p.removeIfClient(key, nil)
}

// Failed operations may refer to a client that has already been replaced.
func (p *sessionPool) removeIfClient(key string, expected *gossh.Client) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	entry, ok := p.sessions[key]
	if !ok || expected != nil && entry.client != expected {
		return false
	}
	entry.close()
	delete(p.sessions, key)
	return true
}

// armIdleLocked starts or restarts an entry's idle timer. With no idle timeout
// there is no timer, so nothing runs in the background. Must hold p.mu.
func (p *sessionPool) armIdleLocked(e *sessionEntry) {
	if p.idle <= 0 {
		if e.idleTimer != nil {
			e.idleTimer.Stop()
		}
		return
	}
	if e.idleTimer == nil {
		e.idleTimer = time.AfterFunc(p.idle, func() { p.expire(e) })
		return
	}
	e.idleTimer.Reset(p.idle)
}

// touchLocked records a use and restarts the idle countdown. Must hold p.mu.
func (p *sessionPool) touchLocked(e *sessionEntry) {
	e.lastUsed = time.Now()
	p.armIdleLocked(e)
}

// expire closes an entry that has been unused for the idle timeout. A busy
// entry is skipped here; its release restarts the countdown.
func (p *sessionPool) expire(e *sessionEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idle <= 0 || e.busy > 0 || p.sessions[e.key] != e {
		return
	}
	if rest := p.idle - time.Since(e.lastUsed); rest > 0 {
		e.idleTimer.Reset(rest)
		return
	}
	e.close()
	delete(p.sessions, e.key)
}

// hold marks the entry that owns client as busy. The returned func must be
// called exactly once.
func (p *sessionPool) hold(client *gossh.Client) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.sessions {
		if e.client == client {
			e.busy++
			return func() { p.release(e) }
		}
	}
	return func() {}
}

func (p *sessionPool) release(e *sessionEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e.busy--
	if p.sessions[e.key] == e {
		p.touchLocked(e)
	}
}

// HoldClient keeps a pooled connection from being idle-closed or evicted until
// the returned func is called. Wrap every operation on a pooled client with it;
// the release also counts as use.
func HoldClient(client *gossh.Client) func() {
	return pool.hold(client)
}

// SetIdleTimeout closes pooled connections unused for d. Zero keeps them open
// until disconnect=true or agent-tool exits, which is the default. It applies
// to connections already pooled.
func SetIdleTimeout(d time.Duration) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.idle = d
	for _, e := range pool.sessions {
		pool.armIdleLocked(e)
	}
}

// IdleTimeout returns the current idle timeout. Zero means connections stay open.
func IdleTimeout() time.Duration {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	return pool.idle
}

// GetClient returns a pooled SSH client for the given input, creating a new
// connection if needed. This is the exported entry point for other packages
// (e.g. sftp) to reuse the SSH session pool.
func GetClient(input SSHInput) (*gossh.Client, bool, error) {
	return GetClientContext(context.Background(), input)
}

// GetClientContext resolves and SSRF-checks the target (and jump host) here and
// dials the resolved addresses. Callers that only checked the hostname earlier
// are therefore not exposed to DNS rebinding before the connection is opened.
func GetClientContext(ctx context.Context, input SSHInput) (*gossh.Client, bool, error) {
	if err := validateInput(&input); err != nil {
		return nil, false, err
	}
	resolvedIP, err := common.CheckHostSSRF(ctx, input.Host, common.GetAllowSSHPrivate(), "ssh")
	if err != nil {
		return nil, false, err
	}
	jumpResolvedIP := ""
	if input.JumpHost != "" {
		jumpResolvedIP, err = common.CheckHostSSRF(ctx, input.JumpHost, common.GetAllowSSHPrivate(), "ssh")
		if err != nil {
			return nil, false, fmt.Errorf("jump_host: %w", err)
		}
	}
	key := sessionKey(input)
	return pool.getOrCreate(input.requestSession, key, func() (*dialResult, error) {
		return dial(ctx, input, resolvedIP, jumpResolvedIP)
	})
}

// RemoveClient only removes legacy nil-owner connections. MCP callers must use
// RemoveClientFor with the resolved request input.
func RemoveClient(host string, port int, user string) bool {
	prefix := fmt.Sprintf("%s:%d:%s:", host, port, user)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	removed := false
	for key, entry := range pool.sessions {
		if entry.owner == nil && strings.HasPrefix(key, prefix) {
			entry.close()
			delete(pool.sessions, key)
			removed = true
		}
	}
	return removed
}

// RemoveClientFor removes only the session matching the full connection identity.
func RemoveClientFor(input SSHInput) bool {
	if err := validateInput(&input); err != nil {
		return false
	}
	return pool.remove(sessionKey(input))
}

// RemoveBrokenClient only removes the connection used by the failed operation.
func RemoveBrokenClient(input SSHInput, client *gossh.Client) bool {
	if client == nil || validateInput(&input) != nil {
		return false
	}
	return pool.removeIfClient(sessionKey(input), client)
}

// evictOldestLocked removes this owner's least recently used session that is
// not busy. Must be called with p.mu held.
func (p *sessionPool) evictOldestLocked(owner *mcp.ServerSession) bool {
	var oldestKey string
	var oldestTime time.Time

	for key, entry := range p.sessions {
		if entry.owner != owner || entry.busy > 0 {
			continue
		}
		if oldestKey == "" || entry.lastUsed.Before(oldestTime) {
			oldestKey = key
			oldestTime = entry.lastUsed
		}
	}

	if oldestKey != "" {
		if entry, ok := p.sessions[oldestKey]; ok {
			entry.close()
		}
		delete(p.sessions, oldestKey)
		return true
	}
	return false
}
