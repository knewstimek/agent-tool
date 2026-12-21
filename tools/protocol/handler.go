package protocol

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agent-tool/common"
	"agent-tool/internal/vault"
	"agent-tool/tools/ssh"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxBytes = 32768

type Output struct {
	Result string `json:"result"`
}

func result(text string, err error) (*mcp.CallToolResult, Output, error) {
	if err != nil {
		text = err.Error()
	}
	if len(text) > maxBytes {
		text = text[:maxBytes] + "\n[truncated]"
	}
	text = strings.ToValidUTF8(text, "�")
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: err != nil}, Output{text}, nil
}

func complete(ctx context.Context, c vault.Credentials, text string, err error) (*mcp.CallToolResult, Output, error) {
	if err != nil {
		if ctx.Err() != nil {
			return result("", ctx.Err())
		}
		return result("", fmt.Errorf("operation failed: %s", c.ErrorText(err)))
	}
	if c.Password != "" {
		text = strings.ReplaceAll(text, c.Password, "[redacted]")
	}
	return result(text, nil)
}

func allowedPayload(s string) error {
	if len(s) > maxBytes || !utf8.ValidString(s) {
		return fmt.Errorf("expected up to 32768 bytes of UTF-8 text")
	}
	if hits := common.ScanSensitiveData(s); len(hits) > 0 {
		return fmt.Errorf("payload contains sensitive data")
	}
	return nil
}

func address(c vault.Credentials) string { return net.JoinHostPort(c.Host, strconv.Itoa(c.Port)) }

func dial(ctx context.Context, addr string, private bool, policy string, secure bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, _, err := common.CheckHostSSRF(ctx, host, private, policy)
	if err != nil {
		// The original text names the host and its resolved address.
		return nil, fmt.Errorf("host blocked or unresolved; check the profile host and allow_%s_private", policy)
	}
	conn, err := ssh.CurrentRoute(ctx).DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if secure {
		wrapped := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := wrapped.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	return conn, nil
}

type BrokerInput struct {
	SSHProfile        string `json:"ssh_profile,omitempty" jsonschema:"Optional SSH profile. Defaults to the saved route."`
	ProfileKind       string `json:"profile_kind" jsonschema:"mqtt, amqp or kafka"`
	ConnectionProfile string `json:"connection_profile" jsonschema:"Broker vault profile"`
	Operation         string `json:"operation" jsonschema:"publish or read. AMQP also supports inspect and Kafka supports offsets."`
	Topic             string `json:"topic" jsonschema:"MQTT topic, RabbitMQ queue or Kafka topic"`
	Payload           string `json:"payload,omitempty" jsonschema:"UTF-8 text for publish, up to 32768 bytes"`
	Partition         int    `json:"partition,omitempty" jsonschema:"Kafka partition, default 0"`
	Offset            *int64 `json:"offset,omitempty" jsonschema:"Kafka read offset, default earliest available"`
	Timeout           int    `json:"timeout_sec,omitempty" jsonschema:"1 to 60 seconds, default 15"`
}

func RegisterBroker(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{Name: "broker", Description: "Publish or read one MQTT 5, RabbitMQ (AMQP 0-9-1) or Kafka message. Use inspect for queue counts. AMQP read requeues. Kafka reads leave offsets uncommitted."}, handleBroker)
}
func handleBroker(ctx context.Context, _ *mcp.CallToolRequest, in BrokerInput) (*mcp.CallToolResult, Output, error) {
	kind := in.ProfileKind
	if !vault.IsProtocol(kind) || kind == vault.SMB || in.Topic == "" || in.Timeout < 0 || in.Timeout > 60 || in.Partition < 0 || in.Offset != nil && *in.Offset < 0 {
		return result("", fmt.Errorf("check broker kind, topic, timeout and partition or offset"))
	}
	if in.Operation != "publish" && in.Operation != "read" && !(kind == vault.AMQP && in.Operation == "inspect") && !(kind == vault.Kafka && in.Operation == "offsets") {
		return result("", fmt.Errorf("unsupported broker operation"))
	}
	if in.Operation != "publish" && in.Payload != "" || kind != vault.Kafka && (in.Offset != nil || in.Partition != 0) {
		return result("", fmt.Errorf("unexpected payload or Kafka options"))
	}
	if err := allowedPayload(in.Payload); err != nil {
		return result("", err)
	}
	if in.Timeout == 0 {
		in.Timeout = 15
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(in.Timeout)*time.Second)
	defer cancel()
	c, err := vault.Resolve(ctx, kind, in.ConnectionProfile)
	if err != nil {
		return result("", err)
	}
	route, err := ssh.SelectRoute(in.SSHProfile, c.SSHProfile)
	if err != nil {
		return result("", err)
	}
	ctx, cleanup, err := ssh.WithRoute(ctx, route)
	if err != nil {
		return result("", err)
	}
	defer cleanup()
	var text string
	if kind == vault.Kafka {
		text, err = runKafka(ctx, c, in)
	} else {
		conn, e := dial(ctx, address(c), common.GetAllowRedisPrivate(), "redis", *c.TLS)
		if e != nil {
			return result("", fmt.Errorf("broker connection failed: %s", c.ErrorText(e)))
		}
		defer conn.Close()
		if kind == vault.MQTT {
			text, err = runMQTT(ctx, conn, c, in)
		} else {
			text, err = runAMQP(ctx, conn, c, in)
		}
	}
	return complete(ctx, c, text, err)
}
