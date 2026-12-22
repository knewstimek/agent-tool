package vault

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// testPEM returns a matching RSA key and self-signed certificate.
func testPEM(t *testing.T) (key, cert string) {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func writeFixture(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The documented JSON is what an agent copies, so every example has to register
// and every connection flag has to have its field listed.
func TestImportFormatsMatchKinds(t *testing.T) {
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(t.TempDir(), "profiles.sqlite"))
	key, cert := testPEM(t)
	keyFile := writeFixture(t, "key.pem", key)
	account, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "user@example.invalid", "private_key": key})
	accountFile := writeFixture(t, "account.json", string(account))
	fill := strings.NewReplacer("REGION", "test-1", "PORT", "8443", "BOT_ID:BOT_TOKEN", "123:fixture",
		"TENANT_ID", "tenant", "TENANCY_OCID/USER_OCID/KEY_FINGERPRINT", "tenancy/user/aa:bb")

	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			var fields map[string]string
			if err := json.Unmarshal([]byte(fill.Replace(k.example)), &fields); err != nil {
				t.Fatal(err)
			}
			for name, value := range fields {
				if value == "PEM" && name == "certificate" {
					fields[name] = cert
				} else if value == "PEM" {
					fields[name] = key
				}
			}
			raw, _ := json.Marshal(fields)
			if err := RunCLI(t.Context(), []string{"put", k.name, "example", "--input", writeFixture(t, "in.json", string(raw))}); err != nil {
				t.Errorf("example was rejected: %v", err)
			}
			if _, err := Resolve(t.Context(), k.name, "example"); err != nil {
				t.Errorf("stored example does not load: %v", err)
			}

			documented := strings.Split(k.optional, ", ")
			for name := range fields {
				documented = append(documented, name)
			}
			for _, name := range documented {
				// A known field of another type is a mismatch, not unknown.
				if err := parseCredentials([]byte(`{"`+name+`":[]}`), new(Credentials)); err == nil || strings.Contains(err.Error(), "unknown field") {
					t.Errorf("documented field %q: %v", name, err)
				}
			}
			var c Credentials
			flags := flag.NewFlagSet("", flag.ContinueOnError)
			connectionFlags(flags, k.name, &c, new(secretPrompts))
			flags.VisitAll(func(f *flag.Flag) {
				value := "1"
				if f.Name == "service-account" {
					value = accountFile
				} else if strings.HasSuffix(f.Name, "-file") {
					value = keyFile
				}
				if err := flags.Set(f.Name, value); err != nil {
					t.Errorf("--%s: %v", f.Name, err)
				}
			})
			var set map[string]any
			raw, _ = json.Marshal(c)
			_ = json.Unmarshal(raw, &set)
			for name := range set {
				if !slices.Contains(documented, name) {
					t.Errorf("field %q has a flag but is not documented", name)
				}
			}
		})
	}
}

func TestImportFlagsCompleteJSON(t *testing.T) {
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(t.TempDir(), "profiles.sqlite"))
	key, _ := testPEM(t)
	other, _ := testPEM(t)
	keyFile := writeFixture(t, "key.pem", key)
	const id = `"access_key_id":"tenancy/user/aa:bb"`
	const compute, identity = "https://iaas.test-1.oraclecloud.com", "https://identity.test-1.oraclecloud.com"
	put := func(kind, content string, args ...string) error {
		return RunCLI(t.Context(), append([]string{"put", kind, t.Name(), "--input", writeFixture(t, "in.json", content)}, args...))
	}

	// A byte order mark is what PowerShell writes before UTF-8 text.
	if err := put(OCI, "\xef\xbb\xbf{"+id+"}", "--key-file", keyFile, "--endpoint", compute, "--endpoint", identity+"/"); err != nil {
		t.Fatal(err)
	}
	c, err := Resolve(t.Context(), OCI, t.Name())
	if err != nil || c.PrivateKey != key || !slices.Equal(c.Origins(), []string{compute, identity}) {
		t.Fatalf("flags did not complete the JSON: %v %v", c.Origins(), err)
	}

	withKey, _ := json.Marshal(map[string]string{"access_key_id": "tenancy/user/aa:bb", "private_key": other, "endpoint": compute})
	for _, tc := range []struct {
		name, kind, content string
		args                []string
		want                []string
	}{
		{"endpoint conflict", OCI, string(withKey), []string{"--endpoint", identity}, []string{"--endpoint"}},
		{"key conflict", OCI, string(withKey), []string{"--key-file", keyFile}, []string{"--key-file"}},
		// The typed value equals the default here, and turning TLS off silently would be the worst outcome.
		{"TLS conflict", Postgres, `{"host":"h","user":"u","password":"private-pass","database":"d","tls":false}`, []string{"--tls"}, []string{"--tls"}},
		{"route conflict", GitHub, `{"token":"private-token","ssh_profile":"one"}`, []string{"--ssh-profile", "two"}, []string{"--ssh-profile"}},
		{"prompt with JSON", SSH, `{"host":"h","user":"u","password":"private-pass"}`, []string{"--key-passphrase"}, []string{"passphrase", "JSON"}},
		{"unknown field", OCI, `{"tenancy":"private-id"}`, nil, []string{`unknown field "tenancy"`, "TENANCY_OCID/USER_OCID/KEY_FINGERPRINT"}},
		{"wrong type", MySQL, `{"host":"h","user":"u","password":"private-pass","port":"3306"}`, nil, []string{`"port" must be of type int`}},
		{"syntax", MySQL, `{"password":"private-pass" private}`, nil, []string{"syntax error at byte 28"}},
		{"trailing data", MySQL, `{"host":"h","user":"u","password":"private-pass"} {}`, nil, []string{"one object"}},
		{"empty", MySQL, "", nil, []string{"empty or incomplete"}},
		{"array", MySQL, `["private-pass"]`, nil, []string{"expected an object"}},
		{"missing value", OCI, "{" + id + "}", nil, []string{"endpoint must be", `"private_key":"PEM"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := put(tc.kind, tc.content, append(tc.args, "--revision", "0")...)
			if err == nil {
				t.Fatal("import was accepted")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q: %v", want, err)
				}
			}
			if strings.Contains(err.Error(), "private-") || strings.Contains(err.Error(), "BEGIN") {
				t.Errorf("error exposes the input: %v", err)
			}
		})
	}
}

// These registrations need no terminal because files supply every secret.
func TestPutFromFlagsOnly(t *testing.T) {
	t.Setenv("AGENT_TOOL_VAULT_FILE", filepath.Join(t.TempDir(), "profiles.sqlite"))
	key, cert := testPEM(t)
	jump, _ := testPEM(t)
	keyFile, certFile := writeFixture(t, "key.pem", key), writeFixture(t, "cert.pem", cert)
	account, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "user@example.invalid", "private_key": key})
	put := func(kind string, args ...string) Credentials {
		t.Helper()
		if err := RunCLI(t.Context(), append([]string{"put", kind, "flags"}, args...)); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		c, err := Resolve(t.Context(), kind, "flags")
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		return c
	}
	if c := put(SSH, "--host", "h", "--user", "u", "--key-file", keyFile, "--jump-host", "j", "--jump-key-file", writeFixture(t, "jump.pem", jump)); c.PrivateKey != key || c.JumpPrivateKey != jump || c.Password != "" || c.HostKeyCheck != "tofu" {
		t.Error("SSH keys or defaults were not stored")
	}
	if c := put(GCP, "--service-account", writeFixture(t, "account.json", string(account)), "--endpoint", "https://compute.googleapis.com", "--endpoint", "https://storage.googleapis.com"); c.User != "user@example.invalid" || c.PrivateKey != key || c.Scope == "" || len(c.Origins()) != 2 {
		t.Error("GCP account, scope or endpoints were not stored")
	}
	if c := put(Docker, "--endpoint", "https://h:2376", "--ca-file", certFile, "--cert-file", certFile, "--key-file", keyFile); c.CA != cert || c.Certificate != cert || c.PrivateKey != key {
		t.Error("Docker certificates were not stored")
	}
	for _, path := range []string{writeFixture(t, "empty.pem", ""), filepath.Join(t.TempDir(), "missing.pem")} {
		if err := RunCLI(t.Context(), []string{"put", SSH, "bad", "--host", "h", "--user", "u", "--key-file", path}); err == nil || !strings.Contains(err.Error(), "key-file") {
			t.Errorf("unusable key file: %v", err)
		}
	}
}

func TestSeveralEndpoints(t *testing.T) {
	key, _ := testPEM(t)
	decode := func(kind, endpoint string) error {
		raw, _ := json.Marshal(Credentials{
			Endpoint: endpoint, PrivateKey: key, AccessKeyID: "tenancy/user/aa:bb", User: "user", Password: "fixture", Scope: "scope", Token: "fixture", SecretAccessKey: "fixture",
		})
		_, err := Decode(kind, raw)
		return err
	}
	for kind, domain := range map[string]string{OCI: "oraclecloud.com", GCP: "googleapis.com"} {
		if err := decode(kind, "https://a."+domain+", https://b."+domain); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		// Every origin receives credentials, so one bad entry rejects the list.
		for _, bad := range []string{"https://example.invalid", "https://" + domain + ".example.invalid", "http://b." + domain, "https://b." + domain + "/path", ""} {
			if err := decode(kind, "https://a."+domain+","+bad); err == nil {
				t.Errorf("%s accepted %q", kind, bad)
			}
		}
	}
	for _, kind := range []string{API, NCloud, GitHub, VMware} {
		if err := decode(kind, "https://a.ntruss.com,https://b.ntruss.com"); err == nil || !strings.Contains(err.Error(), "one endpoint") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestUnknownKindListsKinds(t *testing.T) {
	for _, args := range [][]string{{"put", "oracle-cloud", "x"}, {"list", "oracle-cloud"}} {
		if err := RunCLI(t.Context(), args); err == nil || !strings.Contains(err.Error(), ", oci,") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
