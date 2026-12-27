package tlscheck

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func resultText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	content, _ := res.Content[0].(*mcp.TextContent)
	if content == nil {
		return ""
	}
	return content.Text
}

func TestTLSMetadataCheckUsesResolvedTargets(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "100.100.100.200"} {
		res, _, err := Handle(t.Context(), nil, TLSCheckInput{Host: host})
		if err != nil || res == nil || !res.IsError || !strings.Contains(resultText(res), "cloud metadata") {
			t.Errorf("%s: result=%q err=%v", host, resultText(res), err)
		}
	}
	targets, err := resolveTLSHost(t.Context(), "127.0.0.1")
	if err != nil || len(targets) != 1 || targets[0] != "127.0.0.1" {
		t.Fatalf("literal address resolution: %v %v", targets, err)
	}
}
