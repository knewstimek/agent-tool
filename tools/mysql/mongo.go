package mysql

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"agent-tool/internal/vault"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func mongoCommand(in SQLInput) (bson.D, bool, error) {
	var cmd bson.D
	if bson.UnmarshalExtJSON([]byte(in.Query), false, &cmd) != nil || len(cmd) == 0 {
		return nil, false, fmt.Errorf("expected a MongoDB Extended JSON command")
	}
	for _, e := range cmd {
		if e.Key == "$db" {
			return nil, false, fmt.Errorf("use the profile database")
		}
	}
	switch cmd[0].Key {
	case "find", "listCollections", "listIndexes":
		return cmd, true, nil
	case "aggregate":
		found := false
		for _, e := range cmd {
			if e.Key == "cursor" {
				found = true
			}
			if e.Key == "pipeline" && !in.Exec {
				stages, ok := e.Value.(bson.A)
				if !ok {
					return nil, false, fmt.Errorf("expected a pipeline array")
				}
				for _, stage := range stages {
					d, ok := stage.(bson.D)
					if !ok || len(d) != 1 || d[0].Key == "$out" || d[0].Key == "$merge" {
						return nil, false, fmt.Errorf("use exec=true for output stages")
					}
				}
			}
		}
		if !found {
			cmd = append(cmd, bson.E{Key: "cursor", Value: bson.D{}})
		}
		return cmd, true, nil
	case "ping", "count", "distinct", "dbStats", "collStats":
		return cmd, false, nil
	case "insert", "update", "delete", "findAndModify":
		if !in.Exec {
			return nil, false, fmt.Errorf("writes require exec=true")
		}
		return cmd, false, nil
	default:
		return nil, false, fmt.Errorf("unsupported MongoDB command; see tools/sql")
	}
}

func mongoQuery(ctx context.Context, c vault.Credentials, ip string, in SQLInput, private bool) (*mcp.CallToolResult, MySQLOutput, error) {
	cmd, cursor, err := mongoCommand(in)
	if err != nil {
		return errorResult(err.Error())
	}
	if c.Port == 0 {
		c.Port = 27017
	}
	if c.AuthSource == "" {
		c.AuthSource = c.Database
	}
	port := strconv.Itoa(c.Port)
	opts := options.Client().SetHosts([]string{net.JoinHostPort(c.Host, port)}).SetDirect(true).
		SetDialer(fixedDialer{ctx, net.JoinHostPort(ip, port)}).SetServerSelectionTimeout(time.Duration(in.TimeoutSec) * time.Second).
		SetAuth(options.Credential{Username: c.User, Password: c.Password, AuthSource: c.AuthSource})
	if c.TLS == nil || *c.TLS {
		opts.SetTLSConfig(&tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12})
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return errorResult("invalid MongoDB connection")
	}
	defer client.Disconnect(ctx)
	db := client.Database(c.Database)
	var b strings.Builder
	if private {
		b.WriteString("Private database address\n")
	}
	appendRow := func(raw bson.Raw) bool {
		data, e := bson.MarshalExtJSON(raw, false, false)
		if e != nil || b.Len()+len(data)+1 > defaultMaxOutputChars {
			b.WriteString("[output limit; narrow the projection]")
			return false
		}
		b.Write(data)
		b.WriteByte('\n')
		return true
	}
	failed := func(err error) (*mcp.CallToolResult, MySQLOutput, error) {
		return errorResult("MongoDB command failed: " + c.ErrorText(err, ip))
	}
	if cursor {
		cur, e := db.RunCommandCursor(ctx, cmd)
		if e != nil {
			return failed(e)
		}
		defer cur.Close(ctx)
		for n := 0; cur.Next(ctx); n++ {
			if n == in.MaxRows {
				b.WriteString("[row limit]")
				break
			}
			if !appendRow(cur.Current) {
				break
			}
		}
		if e := cur.Err(); e != nil {
			return failed(e)
		}
	} else {
		raw, e := db.RunCommand(ctx, cmd).Raw()
		if e != nil {
			return failed(e)
		}
		appendRow(raw)
	}
	text := strings.TrimSpace(b.String())
	if text == "" {
		text = "[]"
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, MySQLOutput{Result: text}, nil
}
