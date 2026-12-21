package mysql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"agent-tool/common"
	"agent-tool/internal/vault"
	"github.com/lib/pq"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	oracle "github.com/sijms/go-ora/v2"
)

type SQLInput struct {
	ProfileKind       string `json:"profile_kind" jsonschema:"postgres, mssql or oracle"`
	ConnectionProfile string `json:"connection_profile" jsonschema:"Vault profile name"`
	Query             string `json:"query" jsonschema:"One SQL statement"`
	Exec              bool   `json:"exec,omitempty" jsonschema:"Set true for statements without result rows"`
	MaxRows           int    `json:"max_rows,omitempty" jsonschema:"Default 1000, max 10000"`
	TimeoutSec        int    `json:"timeout_sec,omitempty" jsonschema:"Default 30, max 120"`
}

func RegisterSQL(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{Name: "sql", Description: "Run SQL with a PostgreSQL, SQL Server or Oracle vault profile. Set exec for writes without returned rows."}, handleSQL)
}

type fixedDialer struct {
	ctx  context.Context
	addr string
}

func (d fixedDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("expected TCP")
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.addr)
}
func (d fixedDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(d.ctx, network, addr)
}
func (d fixedDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(d.ctx, timeout)
	defer cancel()
	return d.DialContext(ctx, network, addr)
}

func sqlConnector(ctx context.Context, kind string, c vault.Credentials, ip string, seconds int) (driver.Connector, error) {
	if c.Port == 0 {
		c.Port = map[string]int{vault.Postgres: 5432, vault.MSSQL: 1433, vault.Oracle: 1521}[kind]
	}
	port := strconv.Itoa(c.Port)
	d := fixedDialer{ctx, net.JoinHostPort(ip, port)}
	u := url.URL{Host: net.JoinHostPort(c.Host, port), User: url.UserPassword(c.User, c.Password)}
	secure := c.TLS == nil || *c.TLS
	switch kind {
	case vault.Postgres:
		u.Scheme = "postgres"
		mode := "verify-full"
		if !secure {
			mode = "disable"
		}
		u.RawQuery = url.Values{"dbname": {c.Database}, "sslmode": {mode}, "connect_timeout": {strconv.Itoa(seconds)}}.Encode()
		conn, err := pq.NewConnector(u.String())
		if err != nil {
			return nil, err
		}
		conn.Dialer(d)
		return conn, nil
	case vault.MSSQL:
		u.Scheme = "sqlserver"
		u.RawQuery = url.Values{"database": {c.Database}, "encrypt": {strconv.FormatBool(secure)}, "TrustServerCertificate": {"false"}, "connection timeout": {strconv.Itoa(seconds)}}.Encode()
		conn, err := mssql.NewConnector(u.String())
		if err != nil {
			return nil, err
		}
		conn.Dialer = d
		return conn, nil
	case vault.Oracle:
		dsn := oracle.BuildUrl(c.Host, c.Port, c.Database, c.User, c.Password, map[string]string{"SSL": strconv.FormatBool(secure), "SSL VERIFY": "true", "CONNECTION TIMEOUT": strconv.Itoa(seconds)})
		conn := oracle.NewConnector(dsn).(*oracle.OracleConnector)
		conn.Dialer(d)
		return conn, nil
	}
	return nil, fmt.Errorf("unsupported database")
}

func handleSQL(ctx context.Context, _ *mcp.CallToolRequest, input SQLInput) (*mcp.CallToolResult, MySQLOutput, error) {
	if !vault.IsSQL(input.ProfileKind) || strings.TrimSpace(input.ConnectionProfile) == "" || strings.TrimSpace(input.Query) == "" {
		return errorResult("provide profile_kind (postgres, mssql or oracle), connection_profile and query")
	}
	if input.MaxRows < 0 || input.MaxRows > hardMaxRows || input.TimeoutSec < 0 || input.TimeoutSec > maxTimeoutSec {
		return errorResult("max_rows must be 0..10000 and timeout_sec 0..120")
	}
	if input.MaxRows == 0 {
		input.MaxRows = defaultMaxRows
	}
	if input.TimeoutSec == 0 {
		input.TimeoutSec = defaultTimeoutSec
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(input.TimeoutSec)*time.Second)
	defer cancel()
	c, err := vault.Resolve(ctx, input.ProfileKind, input.ConnectionProfile)
	if err != nil {
		return errorResult(err.Error())
	}
	ip, warning, err := common.CheckHostSSRF(ctx, c.Host, common.GetAllowMySQLPrivate(), "mysql")
	if err != nil {
		return errorResult("database host blocked or unresolved; check allow_mysql_private")
	}
	conn, err := sqlConnector(ctx, input.ProfileKind, c, ip, input.TimeoutSec)
	if err != nil {
		return errorResult("invalid connection profile")
	}
	db := sql.OpenDB(conn)
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err = db.PingContext(ctx); err != nil {
		return errorResult("connection failed; check database, credentials and TLS")
	}
	var result string
	if input.Exec {
		result, err = executeExec(ctx, db, input.Query)
	} else {
		result, err = executeQuery(ctx, db, input.Query, queryLimits{input.MaxRows, defaultMaxColumns, defaultMaxValueChars, defaultMaxOutputChars})
	}
	if err != nil {
		msg := sanitizeError(err, c.Password)
		for _, v := range []string{c.Host, ip, c.User} {
			msg = strings.ReplaceAll(msg, v, "[redacted]")
		}
		return errorResult("query failed: " + msg)
	}
	if warning != "" {
		result = "Private database address\n\n" + result
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, MySQLOutput{Result: result}, nil
}
