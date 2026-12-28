package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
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
// AGENT_LIVE_PASSWORD. SMB (share "live") and SSH (port 2222) use the current
// user; the SSH server reads its keys from AGENT_LIVE_AUTHORIZED_KEYS.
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
	common.SetAllowSSHPrivate(true)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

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
		vault.Oracle:   {Port: 1521, User: "agent", Password: password, Database: "FREEPDB1"},
		vault.SMB:      {User: me.Username, Password: password, Share: "live"},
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

	// Runs before the parallel group, which reaches some servers through it.
	t.Run("ssh", func(t *testing.T) {
		publicKey := regexp.MustCompile(`(?m)^public_key: (ssh-.+)$`)
		var openssh string
		for _, k := range []struct{ keyType, format, passphrase string }{
			{"ed25519", "openssh", ""}, {"ed25519", "openssh", "secret one"}, {"ed25519", "ppk", "secret two"}, {"rsa", "pem", ""}, {"rsa", "ppk", ""},
		} {
			name := fmt.Sprintf("%s-%s-%t", k.keyType, k.format, k.passphrase != "")
			file := filepath.Join(dir, name)
			made, ok := try(t, "ssh_key", args{"operation": "generate", "key_type": k.keyType, "output_format": k.format, "output_passphrase": k.passphrase, "output_path": file, "comment": "live test"})
			line := publicKey.FindStringSubmatch(made)
			if !ok || line == nil {
				t.Fatalf("%s: %s", name, made)
			}
			login := func(more args) args {
				a := args{"host": "localhost", "port": 2222, "user": me.Username, "key_file": file, "passphrase": k.passphrase}
				for key, v := range more {
					a[key] = v
				}
				return a
			}
			// Once only: OpenSSH blocks a source after repeated failed logins.
			if openssh == "" {
				if got, ok := try(t, "ssh", login(args{"command": "true"})); ok {
					t.Fatalf("%s: accepted before it was authorized: %s", name, got)
				}
			}
			if err := os.WriteFile(os.Getenv("AGENT_LIVE_AUTHORIZED_KEYS"), []byte(line[1]+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			expect(t, "ssh", login(args{"command": "echo $((6*7)) '" + text + "'"}), "42 "+text)
			remote := file + ".remote"
			if err := os.WriteFile(file+".local", []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			expect(t, "sftp", login(args{"operation": "upload", "local_path": file + ".local", "remote_path": remote}))
			expect(t, "sftp", login(args{"operation": "download", "local_path": file + ".back", "remote_path": remote}))
			if back, err := os.ReadFile(file + ".back"); err != nil || string(back) != text {
				t.Fatalf("%s: round trip: %q %v", name, back, err)
			}
			if k.passphrase == "" && k.format == "openssh" {
				openssh = file
				key, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				put(vault.SSH, "route", vault.Credentials{Port: 2222, User: me.Username, PrivateKey: string(key)}, false)
			}
		}
		// The parallel group logs in with the key saved in the route profile.
		made, ok := try(t, "ssh_key", args{"input_path": openssh, "output_path": openssh + ".ppk", "output_format": "ppk"})
		line := publicKey.FindStringSubmatch(made)
		if !ok || line == nil {
			t.Fatalf("convert: %s", made)
		}
		if err := os.WriteFile(os.Getenv("AGENT_LIVE_AUTHORIZED_KEYS"), []byte(line[1]+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		expect(t, "ssh", args{"connection_profile": "route", "command": "echo routed"}, "routed")

		tree := filepath.Join(dir, "tree")
		expect(t, "ssh", args{"connection_profile": "route", "command": fmt.Sprintf("mkdir -p '%[1]s/real/sub' && touch '%[1]s/real/sub/kept' && ln -s real '%[1]s/link'", tree)})
		remove := func(name string, recursive bool) args {
			return args{"connection_profile": "route", "operation": "rm", "remote_path": tree + "/" + name, "recursive": recursive}
		}
		if got, ok := try(t, "sftp", remove("link", true)); ok || !strings.Contains(got, "symbolic link") {
			t.Errorf("recursive rm of a link: %s", got)
		}
		if _, err := os.Stat(filepath.Join(tree, "real", "sub", "kept")); err != nil {
			t.Errorf("the directory behind the link changed: %v", err)
		}
		expect(t, "sftp", remove("link", false))
		expect(t, "sftp", remove("real", true))
		if left, err := os.ReadDir(tree); err != nil || len(left) != 0 {
			t.Errorf("left after rm: %v %v", left, err)
		}
	})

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
		for _, db := range []struct{ kind, textType, literal string }{{vault.Postgres, "TEXT", "'"}, {vault.MSSQL, "NVARCHAR(50)", "N'"}, {vault.Oracle, "NVARCHAR2(50)", "N'"}} {
			t.Run(db.kind, func(t *testing.T) {
				t.Parallel()
				query := func(q string, exec bool) args {
					return args{"profile_kind": db.kind, "connection_profile": "live", "query": q, "exec": exec}
				}
				ready(t, func() (string, bool) { return try(t, "sql", query("SELECT 1", false)) })
				expect(t, "sql", query("CREATE TABLE live (id INT PRIMARY KEY, note "+db.textType+", amount DECIMAL(20,4))", true))
				expect(t, "sql", query("INSERT INTO live VALUES (1, "+db.literal+text+"', 1234567890.1234), (2, NULL, NULL)", true), "2")
				expect(t, "sql", query("SELECT * FROM live ORDER BY id", false), text, "1234567890.1234", "NULL")
				if got, ok := try(t, "sql", query("SELECT * FROM missing_table", false)); ok || !strings.Contains(strings.ToLower(got), "missing_table") {
					t.Errorf("missing table: ok=%v %s", ok, got)
				}
				routed := query("SELECT note FROM live WHERE id = 1", false)
				routed["ssh_profile"] = "route"
				expect(t, "sql", routed, text)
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

			opened, ok := try(t, "ssh", args{"operation": "tunnel_open", "connection_profile": "route", "mode": "local", "targets": []string{"localhost:6379"}})
			port := regexp.MustCompile(`"listen_port": ?(\d+)`).FindStringSubmatch(opened)
			id := regexp.MustCompile(`"tunnel_id": ?"([^"]+)"`).FindStringSubmatch(opened)
			if !ok || port == nil || id == nil {
				t.Fatalf("tunnel: %s", opened)
			}
			conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port[1], 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			fmt.Fprint(conn, "PING\r\n")
			if reply, err := bufio.NewReader(conn).ReadString('\n'); err != nil || reply != "+PONG\r\n" {
				t.Errorf("through the tunnel: %q %v", reply, err)
			}
			expect(t, "ssh", args{"operation": "tunnel_close", "tunnel_id": id[1]})
		})
		t.Run("smb", func(t *testing.T) {
			t.Parallel()
			file := func(operation, path string, more args) args {
				a := args{"connection_profile": "live", "operation": operation, "path": path}
				for k, v := range more {
					a[k] = v
				}
				return a
			}
			ready(t, func() (string, bool) { return try(t, "smb", file("list", "", nil)) })
			expect(t, "smb", file("write", "note.txt", args{"content": text}), "wrote")
			expect(t, "smb", file("read", "note.txt", nil), text)
			expect(t, "smb", file("list", "", nil), "note.txt")
			if got, ok := try(t, "smb", file("write", "note.txt", args{"content": "lost"})); ok {
				t.Errorf("replaced a file without overwrite: %s", got)
			}
			expect(t, "smb", file("write", "note.txt", args{"content": "new", "overwrite": true}), "wrote")
			expect(t, "smb", file("read", "note.txt", args{"ssh_profile": "route"}), "new")
			if got, ok := try(t, "smb", file("read", "missing.txt", nil)); ok || strings.Contains(got, password) {
				t.Errorf("missing file: ok=%v %s", ok, got)
			}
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
