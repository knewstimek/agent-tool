package common

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Keep live connections scoped to their originating MCP session.
type Leases[T io.Closer] struct {
	mu       sync.Mutex
	sessions map[*mcp.ServerSession]map[string]T
}

func (l *Leases[T]) Add(ctx context.Context, item T, ttl time.Duration) (string, error) {
	owner := ToolSession(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sessions == nil {
		l.sessions = make(map[*mcp.ServerSession]map[string]T)
	}
	if l.sessions[owner] == nil {
		l.sessions[owner] = make(map[string]T)
		if owner != nil {
			go func() {
				owner.Wait()
				l.mu.Lock()
				items := l.sessions[owner]
				delete(l.sessions, owner)
				l.mu.Unlock()
				for _, v := range items {
					v.Close()
				}
			}()
		}
	}
	items := l.sessions[owner]
	if len(items) >= 16 {
		return "", fmt.Errorf("session limit reached; close an existing connection")
	}
	id := rand.Text()
	items[id] = item
	time.AfterFunc(ttl, func() { l.remove(owner, id) })
	return id, nil
}
func (l *Leases[T]) List(ctx context.Context) map[string]T {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]T)
	for id, v := range l.sessions[ToolSession(ctx)] {
		out[id] = v
	}
	return out
}
func (l *Leases[T]) Remove(ctx context.Context, id string) bool {
	return l.remove(ToolSession(ctx), id)
}
func (l *Leases[T]) remove(owner *mcp.ServerSession, id string) bool {
	l.mu.Lock()
	items := l.sessions[owner]
	v, ok := items[id]
	delete(items, id)
	l.mu.Unlock()
	if ok {
		v.Close()
	}
	return ok
}
