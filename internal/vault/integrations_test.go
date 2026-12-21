package vault

import (
	"strings"
	"testing"
)

func TestIntegrationProfiles(t *testing.T) {
	for _, tc := range []struct {
		kind string
		port int
	}{{MQTT, 8883}, {AMQP, 5671}, {Kafka, 9092}, {SMB, 445}} {
		c, err := Decode(tc.kind, []byte(`{"host":"host.invalid","user":"test","password":"fixture","share":"reports"}`))
		if err != nil || c.Port != tc.port || tc.kind != SMB && (c.TLS == nil || !*c.TLS) {
			t.Fatal(tc.kind, err)
		}
	}
	var login Credentials
	if err := readLogin(strings.NewReader(`{"type":1,"login":{"username":"test","password":"fixture"},"notes":"ignored"}`), SMB, &login); err != nil || login.User != "test" || login.Password != "fixture" {
		t.Fatal("Bitwarden item import failed")
	}
	if err := readLogin(strings.NewReader(`{"type":2}`), SMB, &login); err == nil {
		t.Fatal("accepted unrelated item")
	}
	if _, err := Decode(OAuth2, []byte(`{"token_url":"http://example.invalid/token","endpoint":"https://example.invalid","access_key_id":"id","secret_access_key":"fixture"}`)); err == nil {
		t.Fatal("insecure issuer accepted")
	}
	if _, err := Decode(Telegram, []byte(`{"token":"123:fixture","endpoint":"https://example.invalid"}`)); err == nil {
		t.Fatal("unexpected bot origin accepted")
	}
}
