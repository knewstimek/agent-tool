package httpreq

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"agent-tool/internal/vault"
)

func TestAuthDialUsesRoute(t *testing.T) {
	marker := errors.New("routed")
	var dest string
	dial := routedDial(func(_ context.Context, network, addr string) (net.Conn, error) { dest = addr; return nil, marker }, "api.invalid", "192.0.2.10")
	for input, want := range map[string]string{"api.invalid:443": "192.0.2.10:443", "192.0.2.11:8443": "192.0.2.11:8443"} {
		if _, err := dial(t.Context(), "tcp", input); err != marker || dest != want {
			t.Fatal("route not honored", dest, err)
		}
	}
	dest = ""
	if _, err := dial(t.Context(), "tcp", "169.254.169.254:443"); err == nil || dest != "" {
		t.Fatal("metadata destination not blocked")
	}
}

func TestBasicKeepsResponseKeys(t *testing.T) {
	for _, kind := range []string{vault.API, vault.WebDAV} {
		req, _ := http.NewRequest("GET", "https://example.invalid", nil)
		c := vault.Credentials{Endpoint: "https://example.invalid", Auth: "basic", User: "api", Password: "sample-pass"}
		redact, err := signProfile(t.Context(), req, kind, c, "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		const data = `{"apiVersion":"v1","capital":1}`
		if redact(data) != data || strings.Contains(redact(c.Password), c.Password) || !strings.Contains(redact(req.Header.Get("Authorization")), "[redacted]") {
			t.Fatal("incorrect Basic redaction")
		}
	}
}

func TestSSELineEndingsAndSlotReuse(t *testing.T) {
	ctx := t.Context()
	for i := 0; i < 20; i++ {
		s := newStream(ctx, "sse", 1024)
		id, err := registerStream(ctx, s, 60)
		if err != nil {
			t.Fatal(err)
		}
		var source io.Reader = strings.NewReader("data: first\r\rdata: second\r\n\r\ndata: third\n\n")
		if i%2 == 0 {
			source = iotest.OneByteReader(source)
		}
		s.readSSE(source, func(v string) string { return v })
		close(s.done)
		if len(s.events) != 3 {
			t.Fatal("lost events", len(s.events))
		}
		for _, want := range []string{"first", "second", "third", "ended"} {
			got := callHTTP(t, HTTPReqInput{Operation: "read", StreamID: id})
			if !strings.Contains(got, want) {
				t.Fatal(got)
			}
		}
		if streams.List(ctx)[id] != nil {
			t.Fatal("drained stream still registered")
		}
	}
}
func TestStreamReclaimPreservesUnread(t *testing.T) {
	ctx := t.Context()
	defer func() {
		for id := range streams.List(ctx) {
			streams.Remove(ctx, id)
		}
	}()
	for n := 0; n < 20; n++ {
		s := newStream(ctx, "sse", 1024)
		if _, err := registerStream(ctx, s, 60); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			s.emit("queued")
		}
		close(s.done)
	}
	if len(streams.List(ctx)) != 2 {
		t.Fatal("unread stream discarded or completed streams leaked")
	}
}
