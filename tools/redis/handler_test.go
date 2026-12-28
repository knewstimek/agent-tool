package redis

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	goredis "github.com/redis/go-redis/v9"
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

func TestDangerousCommandsAreBlocked(t *testing.T) {
	for _, cmd := range []string{"SAVE", "save", "EVAL_RO", "FCALL", "FCALL_RO", "REPLCONF", "PSYNC", "SYNC"} {
		res, _, err := Handle(t.Context(), nil, RedisInput{Host: "127.0.0.1", Command: cmd})
		if err != nil || res == nil || !res.IsError || !strings.Contains(resultText(res), "dangerous command") {
			t.Errorf("%q was not blocked: result=%q err=%v", cmd, resultText(res), err)
		}
	}
}

func TestRedisTLSUsesRequestedHostForVerification(t *testing.T) {
	input := RedisInput{
		Host: "cache.example.com",
		TLS:  true,
	}
	opts := newRedisOptions(input, "192.0.2.10", defaultPort, 0, time.Second)
	if opts.Addr != "192.0.2.10:6379" {
		t.Fatalf("Addr = %q, want resolved address", opts.Addr)
	}
	if opts.TLSConfig == nil {
		t.Fatal("TLS configuration is nil")
	}
	if opts.TLSConfig.ServerName != input.Host {
		t.Fatalf("TLS ServerName = %q, want %q", opts.TLSConfig.ServerName, input.Host)
	}
}

func TestFormatResultBoundsValuesAndTotalOutput(t *testing.T) {
	cmd := goredis.NewCmd(context.Background())
	cmd.SetVal([]interface{}{
		strings.Repeat("가", 100),
		strings.Repeat("나", 100),
		strings.Repeat("다", 100),
		strings.Repeat("라", 100),
	})

	got := formatResult(cmd, 10, 50)
	if !utf8.ValidString(got) {
		t.Fatal("formatted Redis output is not valid UTF-8")
	}
	if utf8.RuneCountInString(got) > 50 {
		t.Fatalf("formatted output has %d characters, want at most 50", utf8.RuneCountInString(got))
	}
	if !strings.Contains(got, "Output truncated") {
		t.Fatalf("formatted output does not report truncation: %q", got)
	}
}

func TestFormatResultBoundsScalarValue(t *testing.T) {
	cmd := goredis.NewCmd(context.Background())
	cmd.SetVal(strings.Repeat("한", 100))

	got := formatResult(cmd, 10, 100)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) > 13 {
		t.Fatalf("scalar value was not bounded safely: %q", got)
	}
}
