package vault

import "testing"

func TestServiceValidation(t *testing.T) {
	for _, raw := range []string{
		`{"endpoint":"http://example.invalid","token":"value"}`,
		`{"endpoint":"https://example.invalid/path","token":"value"}`,
		`{"endpoint":"https://example.invalid","token":"value\r\nmore"}`,
		`{"endpoint":"https://example.invalid","auth":"custom_header","header":"Host","token":"value"}`,
		`{"endpoint":"https://example.invalid","auth":"basic","user":"a:b","password":"value"}`,
	} {
		if _, err := Decode(API, []byte(raw)); err == nil {
			t.Fatal("invalid API profile accepted")
		}
	}
	c, err := Decode(Redis, []byte(`{"host":"example.invalid","user":"acl","database":"3"}`))
	if err != nil || c.Database != "3" || c.TLS == nil || !*c.TLS {
		t.Fatal("invalid Redis defaults")
	}
}
