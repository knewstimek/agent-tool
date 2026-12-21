package httpreq

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"agent-tool/common"
	"agent-tool/internal/vault"
	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stream struct {
	Kind    string    `json:"kind"`
	URL     string    `json:"listen_url,omitempty"`
	Expires time.Time `json:"expires_utc"`
	ctx     context.Context
	cancel  context.CancelFunc
	events  chan string
	done    chan struct{}
	limit   int
	ws      *websocket.Conn
	cleanup func()
	once    sync.Once
}

var streams common.Leases[*stream]

func (s *stream) Close() error {
	s.once.Do(func() {
		s.cancel()
		if s.ws != nil {
			s.ws.CloseNow()
		}
		if s.cleanup != nil {
			s.cleanup()
		}
	})
	return nil
}
func (s *stream) emit(value string) bool {
	if len(value) > s.limit {
		value = "[event exceeds max_response_kb]"
	}
	select {
	case s.events <- value:
		return true
	case <-s.ctx.Done():
		return false
	}
}
func streamResult(v any) (*mcp.CallToolResult, HTTPReqOutput, error) {
	raw, _ := json.Marshal(v)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, HTTPReqOutput{Result: string(raw)}, nil
}
func newStream(ctx context.Context, kind string, limit int) *stream {
	live, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &stream{Kind: kind, ctx: live, cancel: cancel, events: make(chan string, 16), done: make(chan struct{}), limit: limit}
}
func registerStream(ctx context.Context, s *stream, seconds int) (string, error) {
	if seconds == 0 {
		seconds = 1800
	}
	if seconds < 1 || seconds > 86400 {
		return "", fmt.Errorf("ttl_sec must be 1..86400")
	}
	ttl := time.Duration(seconds) * time.Second
	s.Expires = time.Now().UTC().Add(ttl)
	// Recover drained streams even when the caller never polls for EOF.
	for id, old := range streams.List(ctx) {
		select {
		case <-old.done:
			if len(old.events) == 0 {
				streams.Remove(ctx, id)
			}
		default:
		}
	}
	return streams.Add(ctx, s, ttl)
}

func streamControl(ctx context.Context, in HTTPReqInput) (*mcp.CallToolResult, HTTPReqOutput, error) {
	if in.Operation == "webhook_open" {
		return openWebhook(ctx, in)
	}
	if in.Operation == "list" {
		return streamResult(streams.List(ctx))
	}
	s := streams.List(ctx)[in.StreamID]
	if s == nil {
		return errorResult("unknown or expired stream_id")
	}
	if in.Operation == "close" {
		streams.Remove(ctx, in.StreamID)
		return streamResult("closed")
	}
	seconds, ok := common.FlexInt(in.TimeoutSec)
	if !ok || seconds < 0 || seconds > 120 {
		return errorResult("timeout_sec must be 0..120")
	}
	if seconds == 0 {
		seconds = 10
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	if in.Operation == "send" {
		if s.ws == nil || len(in.Body) > s.limit || len(common.ScanSensitiveData(in.Body)) > 0 {
			return errorResult("send requires a WebSocket and a bounded non-sensitive body")
		}
		if err := s.ws.Write(ctx, websocket.MessageText, []byte(in.Body)); err != nil {
			return errorResult("WebSocket send failed")
		}
		return streamResult("sent")
	}
	event := func(v string) (*mcp.CallToolResult, HTTPReqOutput, error) {
		return streamResult(map[string]string{"event": v})
	}
	select {
	case v := <-s.events:
		return event(v)
	case <-ctx.Done():
		return streamResult(map[string]string{"status": "timeout"})
	case <-s.ctx.Done():
		return streamResult(map[string]string{"status": "closed"})
	case <-s.done:
		select {
		case v := <-s.events:
			return event(v)
		default:
			streams.Remove(ctx, in.StreamID)
			return streamResult(map[string]string{"status": "ended"})
		}
	}
}

func openWebhook(ctx context.Context, in HTTPReqInput) (*mcp.CallToolResult, HTTPReqOutput, error) {
	if in.ConnectionProfile == "" || in.ProfileKind != "" && in.ProfileKind != vault.Webhook {
		return errorResult("use a webhook connection_profile")
	}
	c, err := vault.Resolve(ctx, vault.Webhook, in.ConnectionProfile)
	if err != nil {
		return errorResult(err.Error())
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", c.Port))
	if err != nil {
		return errorResult("cannot bind loopback webhook port")
	}
	s := newStream(ctx, "webhook", defaultMaxRespKB*1024)
	s.URL = "http://" + l.Addr().String() + "/events"
	server := &http.Server{Handler: s.webhook(c), ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	s.cleanup = func() { server.Close(); l.Close() }
	id, err := registerStream(ctx, s, in.TTL)
	if err != nil {
		s.Close()
		return errorResult(err.Error())
	}
	go func() { defer close(s.done); server.Serve(l) }()
	return streamResult(map[string]any{"stream_id": id, "receiver": s})
}
func (s *stream) webhook(c vault.Credentials) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/events" {
			w.WriteHeader(404)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(s.limit)))
		if err != nil {
			w.WriteHeader(413)
			return
		}
		want, got := "Bearer "+c.Token, r.Header.Get("Authorization")
		if c.Auth == "github" {
			mac := hmac.New(sha256.New, []byte(c.Token))
			mac.Write(body)
			want = "sha256=" + hex.EncodeToString(mac.Sum(nil))
			got = r.Header.Get("X-Hub-Signature-256")
		}
		if !hmac.Equal([]byte(want), []byte(got)) {
			w.WriteHeader(401)
			return
		}
		if !utf8.Valid(body) {
			w.WriteHeader(415)
			return
		}
		select {
		case s.events <- strings.ReplaceAll(string(body), c.Token, "[redacted]"):
			w.WriteHeader(202)
		default:
			w.WriteHeader(429)
		}
	})
}

func openStream(ctx context.Context, in HTTPReqInput, req *http.Request, client *http.Client, redact func(string) string, cleanup func(), handedOff *bool, limit int, warning string) (*mcp.CallToolResult, HTTPReqOutput, error) {
	s := newStream(ctx, strings.TrimSuffix(in.Operation, "_open"), limit)
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	var pump func()
	if in.Operation == "ws_open" {
		ws, resp, err := websocket.Dial(s.ctx, req.URL.String(), &websocket.DialOptions{HTTPClient: client, HTTPHeader: req.Header})
		if err != nil {
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			s.cancel()
			return errorResult("WebSocket handshake failed")
		}
		ws.SetReadLimit(int64(limit))
		s.ws = ws
		pump = func() {
			defer ws.CloseNow()
			for {
				kind, data, err := ws.Read(s.ctx)
				if err != nil {
					return
				}
				value := redact(string(data))
				if kind == websocket.MessageBinary {
					value = "base64:" + base64.StdEncoding.EncodeToString([]byte(value))
				}
				if !s.emit(value) {
					return
				}
			}
		}
	} else {
		client.Timeout = 0
		req.Header.Set("Accept", "text/event-stream")
		resp, err := client.Do(req.WithContext(s.ctx))
		if err != nil {
			s.cancel()
			return errorResult("SSE request failed")
		}
		ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
		if resp.StatusCode/100 != 2 || !strings.EqualFold(strings.TrimSpace(ct), "text/event-stream") {
			resp.Body.Close()
			s.cancel()
			return errorResult("expected a successful text/event-stream response")
		}
		pump = func() { defer resp.Body.Close(); s.readSSE(resp.Body, redact) }
	}
	stop()
	id, err := registerStream(ctx, s, in.TTL)
	if err != nil {
		s.Close()
		return errorResult(err.Error())
	}
	*handedOff = true
	go func() { defer close(s.done); defer cleanup(); pump() }()
	opened := map[string]any{"stream_id": id, "stream": s}
	if warning != "" {
		opened["warning"] = warning
	}
	return streamResult(opened)
}

// CR must dispatch immediately, even when a following LF arrives in another read.
func sseLines() bufio.SplitFunc {
	skipLF := false
	return func(data []byte, eof bool) (int, []byte, error) {
		offset := 0
		if skipLF && len(data) > 0 {
			skipLF = false
			if data[0] == '\n' {
				offset = 1
				data = data[1:]
			}
		}
		if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
			skipLF = data[i] == '\r'
			return offset + i + 1, data[:i], nil
		}
		if eof && len(data) > 0 {
			return offset + len(data), data, nil
		}
		return offset, nil, nil
	}
}

func (s *stream) readSSE(r io.Reader, redact func(string) string) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), s.limit+4096)
	scanner.Split(sseLines())
	var id, event string
	var data strings.Builder
	for scanner.Scan() {
		line := strings.TrimPrefix(scanner.Text(), "\ufeff")
		if line == "" {
			if data.Len() > 0 {
				msg, _ := json.Marshal(map[string]string{"id": redact(id), "event": redact(event), "data": redact(strings.TrimSuffix(data.String(), "\n"))})
				if !s.emit(string(msg)) {
					return
				}
			}
			event = ""
			data.Reset()
			continue
		}
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimPrefix(v, " ")
		switch k {
		case "id":
			if !strings.ContainsRune(v, 0) {
				id = v
			}
		case "event":
			event = v
		case "data":
			if data.Len()+len(v) > s.limit {
				s.emit("[SSE event exceeds limit]")
				return
			}
			data.WriteString(v)
			data.WriteByte('\n')
		}
	}
	if scanner.Err() != nil {
		s.emit("[SSE read failed]")
	}
}
