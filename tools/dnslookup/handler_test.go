package dnslookup

import (
	"strings"
	"testing"

	"agent-tool/common"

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

func TestCustomDoHEndpointBlocksSSRFTargets(t *testing.T) {
	old := common.GetEnableDoH()
	common.SetEnableDoH(true)
	t.Cleanup(func() { common.SetEnableDoH(old) })
	useDoH := true
	for _, tc := range []struct {
		endpoint string
		want     string
	}{
		{"https://100.100.100.200/dns-query", "cloud metadata"},
		{"https://169.254.169.254/dns-query", "cloud metadata"},
		{"https://127.0.0.1/dns-query", "private/internal"},
	} {
		res, _, err := Handle(t.Context(), nil, DNSLookupInput{Host: "example.com", UseDoH: &useDoH, DoHEndpoint: tc.endpoint})
		if err != nil || res == nil || !res.IsError || !strings.Contains(resultText(res), tc.want) {
			t.Errorf("%s: result=%q err=%v", tc.endpoint, resultText(res), err)
		}
	}
}
