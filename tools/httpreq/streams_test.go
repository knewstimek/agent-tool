package httpreq

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-tool/common"
	"agent-tool/internal/vault"
	"github.com/coder/websocket"
)

func callHTTP(t *testing.T, input HTTPReqInput) string {
	t.Helper()
	input.NoDoH = true
	input.NoECH = true
	input.TimeoutSec = 3
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result, out, err := Handle(ctx, nil, input)
	if err != nil || result.IsError {
		t.Fatal("operation", input.Operation, result.Content, err)
	}
	return out.Result
}

func TestLiveHTTP(t *testing.T) {
	old := common.GetAllowHTTPPrivate()
	common.SetAllowHTTPPrivate(true)
	defer common.SetAllowHTTPPrivate(old)
	mux := http.NewServeMux()
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, ": hello\r\nid: 1\nevent: test\ndata: first\ndata: second\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	mux.HandleFunc("/socket", func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		kind, data, err := ws.Read(r.Context())
		if err == nil {
			ws.Write(r.Context(), kind, data)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "v.sqlite"))
	path := filepath.Join(dir, "hook.json")
	os.WriteFile(path, []byte(`{"auth":"bearer","token":"test-test-test-test"}`), 0600)
	if err := vault.RunCLI(t.Context(), []string{"put", "webhook", "test", "--input", path}); err != nil {
		t.Fatal(err)
	}
	for _, in := range []HTTPReqInput{{Operation: "sse_open", URL: server.URL + "/events"}, {Operation: "ws_open", URL: "ws" + strings.TrimPrefix(server.URL, "http") + "/socket"}, {Operation: "webhook_open", ConnectionProfile: "test"}} {
		t.Run(in.Operation, func(t *testing.T) {
			raw := callHTTP(t, in)
			var state struct {
				ID       string `json:"stream_id"`
				Receiver struct {
					URL string `json:"listen_url"`
				}
			}
			if json.Unmarshal([]byte(raw), &state) != nil || state.ID == "" {
				t.Fatal(raw)
			}
			defer callHTTP(t, HTTPReqInput{Operation: "close", StreamID: state.ID})
			switch in.Operation {
			case "ws_open":
				callHTTP(t, HTTPReqInput{Operation: "send", StreamID: state.ID, Body: "first"})
			case "webhook_open":
				for _, status := range []int{401, 202} {
					req, _ := http.NewRequest("POST", state.Receiver.URL, strings.NewReader("first"))
					if status == 202 {
						req.Header.Set("Authorization", "Bearer test-test-test-test")
					}
					resp, err := server.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
					if resp.StatusCode != status {
						t.Fatal(resp.StatusCode)
					}
				}
			}
			got := callHTTP(t, HTTPReqInput{Operation: "read", StreamID: state.ID})
			if !strings.Contains(got, "first") || in.Operation == "sse_open" && !strings.Contains(got, "second") {
				t.Fatal(got)
			}
		})
	}
}

func TestSpecIndex(t *testing.T) {
	for _, spec := range []string{`{"swagger":"2.0","paths":{"/books":{"get":{"operationId":"listBooks"}}}}`, "openapi: 3.1.0\npaths:\n  /books:\n    get:\n      operationId: listBooks\n"} {
		result, out, _ := apiIndex(strings.NewReader(spec), "books", func(s string) string { return s }, 1024)
		if result.IsError || !strings.Contains(out.Result, "GET /books listBooks") {
			t.Fatal(out)
		}
	}
}
