package mysql

import (
	"agent-tool/internal/vault"
	"testing"
)

func TestSQLConnectors(t *testing.T) {
	for _, k := range []string{"postgres", "mssql", "oracle"} {
		c, err := vault.Decode(k, []byte(`{"host":"db.invalid","user":"test","password":"test@:/?#","database":"reports"}`))
		if err != nil || c.TLS == nil || !*c.TLS {
			t.Fatal("invalid defaults", k, err)
		}
		conn, err := sqlConnector(t.Context(), k, c, "192.0.2.1", 5)
		if err != nil || conn == nil {
			t.Fatal(k, err)
		}
	}
}
