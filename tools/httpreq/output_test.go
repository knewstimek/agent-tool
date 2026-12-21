package httpreq

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agent-tool/common"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestResponseOutput(t *testing.T) {
	old := common.GetAllowHTTPPrivate()
	common.SetAllowHTTPPrivate(true)
	defer common.SetAllowHTTPPrivate(old)
	mux := http.NewServeMux()
	mux.HandleFunc("/long", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-log")
		fmt.Fprint(w, strings.Repeat("a", 1023)+strings.Repeat("\u4e2d", 1000))
	})
	mux.HandleFunc("/spec", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"openapi":"3.0.0","paths":{"x-note":"text","/a":{"get":{"operationId":"readA"}}}}`)
	})
	mux.HandleFunc("/badspec", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"openapi":"3.0.0","paths":{"/a":"text"}}`)
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: x\n\n")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	defer func() {
		for id := range streams.List(t.Context()) {
			streams.Remove(t.Context(), id)
		}
	}()
	for _, tc := range []struct {
		in    HTTPReqInput
		isErr bool
		want  []string
	}{
		{HTTPReqInput{Method: "GET", URL: server.URL + "/long", MaxResponseKB: float64(1)}, false, []string{"exceeded 1 KB", "aaa"}},
		{HTTPReqInput{Method: "GET", URL: server.URL + "/long", MaxResponseKB: "2"}, false, []string{"exceeded 2 KB", "\u4e2d"}},
		{HTTPReqInput{Operation: "openapi", URL: server.URL + "/spec"}, false, []string{"GET /a readA", "1 matches"}},
		{HTTPReqInput{Operation: "openapi", URL: server.URL + "/badspec"}, true, []string{"path /a must be an object"}},
		{HTTPReqInput{Operation: "sse_open", URL: server.URL + "/events"}, false, []string{`"stream_id"`, `"warning"`}},
		{HTTPReqInput{Operation: "sse_open", URL: server.URL + "/spec"}, true, []string{"text/event-stream"}},
	} {
		tc.in.NoDoH, tc.in.NoECH, tc.in.TimeoutSec = true, true, 3
		result, _, err := Handle(t.Context(), nil, tc.in)
		text := result.Content[0].(*mcp.TextContent).Text
		if err != nil || result.IsError != tc.isErr {
			t.Errorf("%s %s: err=%v %s", tc.in.Operation, tc.in.URL, err, text)
			continue
		}
		for _, want := range append(tc.want, "127.0.0.1", "private") {
			if !strings.Contains(text, want) {
				t.Errorf("%s %s: missing %q in %.300q", tc.in.Operation, tc.in.URL, want, text)
			}
		}
		if strings.Contains(text, "%!") || strings.Contains(text, "Binary response") {
			t.Errorf("%s %s: bad output %.300q", tc.in.Operation, tc.in.URL, text)
		}
	}
}
