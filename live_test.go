package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent-tool/common"
	"agent-tool/internal/vault"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/segmentio/kafka-go"
)

// TestLiveServers runs the data tools against real servers on localhost. The
// live-servers job in .github/workflows/test.yml starts them on their default
// ports with user "agent" (SQL Server: "sa") and the password in
// AGENT_LIVE_PASSWORD.
func TestLiveServers(t *testing.T) {
	password := os.Getenv("AGENT_LIVE_PASSWORD")
	if password == "" {
		t.Skip("set AGENT_LIVE_PASSWORD to test against real servers")
	}
	dir := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(key, dir)
	}
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(dir, "vault.sqlite"))
	common.SetAllowMySQLPrivate(true)
	common.SetAllowRedisPrivate(true)

	put := func(kind, name string, c vault.Credentials, tls bool) {
		t.Helper()
		c.Host, c.TLS = "localhost", &tls
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "profile.json")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := vault.RunCLI(t.Context(), []string{"put", kind, name, "--input", file}); err != nil {
			t.Fatalf("%s profile: %v", kind, err)
		}
	}
	sqlServer := vault.Credentials{Port: 1433, User: "sa", Password: password, Database: "master"}
	put(vault.MSSQL, "verified", sqlServer, true)
	for kind, c := range map[string]vault.Credentials{
		vault.Postgres: {Port: 5432, User: "agent", Password: password, Database: "agent"},
		vault.MSSQL:    sqlServer,
		vault.MongoDB:  {Port: 27017, User: "agent", Password: password, Database: "agent", AuthSource: "admin"},
		vault.AMQP:     {Port: 5672, User: "agent", Password: password, Database: "/"},
		vault.MQTT:     {Port: 1883, User: "agent", Password: password},
		vault.Kafka:    {Port: 9092},
	} {
		put(kind, "live", c, false)
	}

	peer := fullSession(t)
	type args = map[string]any
	try := func(t *testing.T, tool string, a args) (string, bool) {
		t.Helper()
		res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: a})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		return res.Content[0].(*mcp.TextContent).Text, !res.IsError
	}
	expect := func(t *testing.T, tool string, a args, want ...string) {
		t.Helper()
		text, ok := try(t, tool, a)
		if !ok {
			t.Fatalf("%s %v: %s", tool, a["query"], text)
		}
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s: %q is missing in %s", tool, w, text)
			}
		}
	}
	// Containers accept connections some time after the job starts.
	ready := func(t *testing.T, probe func() (string, bool)) {
		t.Helper()
		deadline := time.Now().Add(90 * time.Second)
		for {
			text, ok := probe()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("server not ready: %s", text)
			}
			time.Sleep(time.Second)
		}
	}
	const text = "na\u00efve \u6771\u4eac"

	t.Run("servers", func(t *testing.T) {
		t.Run("mysql", func(t *testing.T) {
			t.Parallel()
			query := func(q string) args {
				return args{"host": "localhost", "user": "agent", "password": password, "database": "agent", "query": q}
			}
			ready(t, func() (string, bool) { return try(t, "mysql", query("SELECT 1")) })
			expect(t, "mysql", query("CREATE TABLE live (id INT PRIMARY KEY, note VARCHAR(50) CHARACTER SET utf8mb4, amount DECIMAL(20,4), at DATETIME)"))
			expect(t, "mysql", query("INSERT INTO live VALUES (1, '"+text+"', 1234567890.1234, '2026-01-02 03:04:05'), (2, NULL, NULL, NULL)"), "2")
			expect(t, "mysql", query("SELECT * FROM live ORDER BY id"), text, "1234567890.1234", "2026-01-02 03:04:05", "NULL")
			if got, ok := try(t, "mysql", query("SELECT * FROM missing_table")); ok || !strings.Contains(got, "missing_table") {
				t.Errorf("missing table: ok=%v %s", ok, got)
			}
		})
		for _, db := range []struct{ kind, textType, literal string }{{vault.Postgres, "TEXT", "'"}, {vault.MSSQL, "NVARCHAR(50)", "N'"}} {
			t.Run(db.kind, func(t *testing.T) {
				t.Parallel()
				query := func(q string, exec bool) args {
					return args{"profile_kind": db.kind, "connection_profile": "live", "query": q, "exec": exec}
				}
				ready(t, func() (string, bool) { return try(t, "sql", query("SELECT 1", false)) })
				expect(t, "sql", query("CREATE TABLE live (id INT PRIMARY KEY, note "+db.textType+", amount DECIMAL(20,4))", true))
				expect(t, "sql", query("INSERT INTO live VALUES (1, "+db.literal+text+"', 1234567890.1234), (2, NULL, NULL)", true), "2")
				expect(t, "sql", query("SELECT * FROM live ORDER BY id", false), text, "1234567890.1234", "NULL")
				if got, ok := try(t, "sql", query("SELECT * FROM missing_table", false)); ok || !strings.Contains(got, "missing_table") {
					t.Errorf("missing table: ok=%v %s", ok, got)
				}
				if db.kind == vault.MSSQL {
					got, ok := try(t, "sql", args{"profile_kind": db.kind, "connection_profile": "verified", "query": "SELECT 1"})
					if ok || !strings.Contains(got, "certificate") {
						t.Errorf("TLS accepted a self-signed certificate: ok=%v %s", ok, got)
					}
				}
			})
		}
		t.Run("mongodb", func(t *testing.T) {
			t.Parallel()
			command := func(q string, exec bool) args {
				return args{"profile_kind": vault.MongoDB, "connection_profile": "live", "query": q, "exec": exec, "timeout_sec": 5}
			}
			ready(t, func() (string, bool) { return try(t, "sql", command(`{"ping": 1}`, false)) })
			expect(t, "sql", command(`{"insert": "live", "documents": [{"_id": 1, "note": "`+text+`"}, {"_id": 2}]}`, true))
			expect(t, "sql", command(`{"find": "live", "filter": {"_id": 1}}`, false), text)
			expect(t, "sql", command(`{"count": "live"}`, false), "2")
		})
		t.Run("redis", func(t *testing.T) {
			t.Parallel()
			command := func(name string, a ...string) args {
				return args{"host": "localhost", "command": name, "args": a}
			}
			ready(t, func() (string, bool) { return try(t, "redis", command("PING")) })
			expect(t, "redis", command("SET", "live", text), "OK")
			expect(t, "redis", command("GET", "live"), text)
			expect(t, "redis", command("HSET", "live-hash", "a", "1", "b", "2"), "2")
			expect(t, "redis", command("HGETALL", "live-hash"), "a", "1", "b", "2")
		})
		broker := func(kind, operation, topic string, more args) args {
			a := args{"profile_kind": kind, "connection_profile": "live", "operation": operation, "topic": topic, "timeout_sec": 20}
			for k, v := range more {
				a[k] = v
			}
			return a
		}
		t.Run("amqp", func(t *testing.T) {
			t.Parallel()
			// The broker tool never creates a queue, so the test declares it.
			ready(t, func() (string, bool) {
				conn, err := amqp.DialConfig("amqp://localhost:5672/", amqp.Config{SASL: []amqp.Authentication{&amqp.PlainAuth{Username: "agent", Password: password}}})
				if err != nil {
					return err.Error(), false
				}
				defer conn.Close()
				ch, err := conn.Channel()
				if err == nil {
					_, err = ch.QueueDeclare("live", true, false, false, false, nil)
				}
				if err != nil {
					return err.Error(), false
				}
				return "", true
			})
			expect(t, "broker", broker(vault.AMQP, "publish", "live", args{"payload": text}), "published")
			expect(t, "broker", broker(vault.AMQP, "inspect", "live", nil), "messages=1")
			expect(t, "broker", broker(vault.AMQP, "read", "live", nil), text)
			if got, ok := try(t, "broker", broker(vault.AMQP, "publish", "missing-queue", args{"payload": "x"})); ok || !strings.Contains(got, "missing-queue") {
				t.Errorf("missing queue: ok=%v %s", ok, got)
			}
		})
		t.Run("mqtt", func(t *testing.T) {
			t.Parallel()
			publish := func(topic string) (string, bool) {
				return try(t, "broker", broker(vault.MQTT, "publish", topic, args{"payload": text}))
			}
			ready(t, func() (string, bool) { return publish("live/probe") })
			type reply struct {
				text string
				err  error
			}
			got := make(chan reply, 1)
			go func() {
				res, err := peer.CallTool(t.Context(), &mcp.CallToolParams{Name: "broker", Arguments: broker(vault.MQTT, "read", "live/topic", nil)})
				if err != nil {
					got <- reply{err: err}
					return
				}
				got <- reply{text: res.Content[0].(*mcp.TextContent).Text}
			}()
			// A message sent before the subscription exists is lost, so keep sending.
			for {
				select {
				case r := <-got:
					if r.err != nil || !strings.Contains(r.text, text) {
						t.Fatalf("read: %v %s", r.err, r.text)
					}
					return
				case <-time.After(300 * time.Millisecond):
					if msg, ok := publish("live/topic"); !ok {
						t.Fatalf("publish: %s", msg)
					}
				}
			}
		})
		t.Run("kafka", func(t *testing.T) {
			t.Parallel()
			// The broker tool never creates a topic on read, so the test does.
			ready(t, func() (string, bool) {
				conn, err := kafka.Dial("tcp", "localhost:9092")
				if err != nil {
					return err.Error(), false
				}
				defer conn.Close()
				if err := conn.CreateTopics(kafka.TopicConfig{Topic: "live", NumPartitions: 1, ReplicationFactor: 1}); err != nil {
					return err.Error(), false
				}
				return "", true
			})
			ready(t, func() (string, bool) { return try(t, "broker", broker(vault.Kafka, "offsets", "live", nil)) })
			expect(t, "broker", broker(vault.Kafka, "publish", "live", args{"payload": text}), "published")
			expect(t, "broker", broker(vault.Kafka, "offsets", "live", nil), "first=0 end_exclusive=1")
			expect(t, "broker", broker(vault.Kafka, "read", "live", nil), "offset=0", text)
		})
	})
}
