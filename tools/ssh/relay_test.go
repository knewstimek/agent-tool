package ssh

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// halfConn is an in-memory connection that can half-close, unlike net.Pipe.
type halfConn struct {
	net.Conn
	r *io.PipeReader
	w *io.PipeWriter
}

func (h halfConn) Read(b []byte) (int, error)  { return h.r.Read(b) }
func (h halfConn) Write(b []byte) (int, error) { return h.w.Write(b) }
func (h halfConn) CloseWrite() error           { return h.w.Close() }
func (h halfConn) Close() error                { h.r.Close(); return h.w.Close() }

func halfPair() (halfConn, halfConn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return halfConn{r: r1, w: w2}, halfConn{r: r2, w: w1}
}

func TestRelayDeliversSlowResponseAfterHalfClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, near := halfPair()
		far, server := halfPair()
		const want = 120
		go func() {
			defer server.Close()
			io.Copy(io.Discard, server)
			for range want {
				time.Sleep(time.Second)
				if _, err := server.Write([]byte("x")); err != nil {
					return
				}
			}
		}()
		go func() {
			relay(t.Context(), far, near)
			far.Close()
			near.Close()
		}()
		client.Write([]byte("request"))
		client.CloseWrite()
		got, err := io.ReadAll(client)
		if err != nil || len(got) != want {
			t.Fatalf("received %d of %d bytes: %v", len(got), want, err)
		}
	})
}
