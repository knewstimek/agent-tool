package httpreq

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agent-tool/internal/vault"
)

type mockToken func(*http.Request) (*http.Response, error)

func (f mockToken) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestServiceProfiles(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	for _, tc := range []struct{ kind, auth, header, prefix string }{
		{"api", "basic", "Authorization", "Basic "},
		{"api", "bearer", "Authorization", "Bearer "},
		{"api", "api_key", "X-Api-Key", "fixture"},
		{"api", "custom_header", "X-Test", "fixture"},
		{"github", "", "Authorization", "Bearer "},
		{"gitlab", "", "Private-Token", "fixture"},
		{"kubernetes", "", "Authorization", "Bearer "},
		{"s3", "", "Authorization", "AWS4-HMAC-SHA256 "},
		{"oci", "", "Authorization", "Signature "},
		{"ncloud", "", "X-Ncp-Apigw-Signature-V2", ""},
		{"azure", "", "Authorization", "Bearer "},
		{"gcp", "", "Authorization", "Bearer "},
	} {
		t.Run(tc.kind+tc.auth, func(t *testing.T) {
			c := vault.Credentials{Endpoint: "https://example.invalid:8443", Auth: tc.auth, Token: "fixture-token", User: "example", Password: "fixture-pass", AccessKeyID: "fixture-id", SecretAccessKey: "fixture-key", Region: "auto"}
			switch tc.kind {
			case "api":
				if tc.auth == "custom_header" {
					c.Header = tc.header
				}
			case "oci":
				c.Endpoint = "https://iaas.test.oraclecloud.com"
				c.PrivateKey = private
				c.AccessKeyID = "tenant/user/aa:bb"
				for _, method := range []string{"POST", "PUT", "PATCH"} {
					empty, _ := http.NewRequest(method, c.Endpoint, nil)
					if err := signOCI(empty, c, "", time.Now()); err != nil || empty.Header.Get("Content-Type") != defaultContentType || empty.Header.Get("X-Content-Sha256") == "" {
						t.Fatalf("missing empty %s headers: %v", method, err)
					}
				}
			case "ncloud":
				c.Endpoint = ""
			case "azure":
				c.Endpoint = ""
				c.Tenant = "tenant"
			case "gcp":
				c.Endpoint = "https://compute.googleapis.com"
				c.Scope = "scope"
				c.PrivateKey = private
			}
			raw, _ := json.Marshal(c)
			c, err := vault.Decode(tc.kind, raw)
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "azure" || tc.kind == "gcp" {
				client := &http.Client{Transport: mockToken(func(r *http.Request) (*http.Response, error) {
					if tc.kind == "azure" && (r.URL.Host != "login.microsoftonline.com" || r.FormValue("client_secret") != c.SecretAccessKey) || tc.kind == "gcp" && (r.URL.Host != "oauth2.googleapis.com" || r.FormValue("assertion") == "") {
						t.Fatal("incorrect token request")
					}
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"access_token":"fixture-oauth","token_type":"Bearer","expires_in":3600}`))}, nil
				})}
				c.Token, err = accessToken(t.Context(), client, tc.kind, c, "")
				if err != nil || c.Token != "fixture-oauth" {
					t.Fatal("token exchange failed", err)
				}
			}
			req, _ := http.NewRequest("POST", c.Endpoint+"/v1/test?a=b", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			redact, err := signProfile(t.Context(), req, tc.kind, c, "{}", time.UnixMilli(1700000000123))
			if err != nil {
				t.Fatal(err)
			}
			v := req.Header.Get(tc.header)
			if v == "" || !strings.HasPrefix(v, tc.prefix) || strings.Contains(redact(v), v) {
				t.Fatal("missing or unredacted credential")
			}
			if tc.kind == "ncloud" && req.Header.Get("X-Ncp-Apigw-Timestamp") != "1700000000123" {
				t.Fatal("wrong timestamp")
			}
			if tc.kind == "oci" && req.Header.Get("X-Content-Sha256") == "" {
				t.Fatal("missing payload digest")
			}
			other, _ := http.NewRequest("GET", "https://unrelated.invalid/", nil)
			if _, err := signProfile(t.Context(), other, tc.kind, c, "", time.Now()); err == nil || len(other.Header) > 0 {
				t.Fatal("wrong origin accepted")
			}
		})
	}
}

func TestRequestsReachOnlyRegisteredOrigins(t *testing.T) {
	c := vault.Credentials{Endpoint: "https://iaas.test.oraclecloud.com,https://identity.test.oraclecloud.com"}
	for url, ok := range map[string]bool{
		"https://iaas.test.oraclecloud.com/v1":       true,
		"https://identity.test.oraclecloud.com/v1":   true,
		"https://database.test.oraclecloud.com/v1":   false,
		"https://identity.test.oraclecloud.com:8443": false,
		"https://test.oraclecloud.com":               false,
	} {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = checkOrigin(req, vault.OCI, c)
		if (err == nil) != ok || err != nil && (!strings.Contains(err.Error(), "https://"+req.URL.Host) || strings.Contains(err.Error(), "iaas")) {
			t.Errorf("%s: %v", url, err)
		}
	}
}

func TestContainerTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	cert := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	payload, _ := json.Marshal(vault.Credentials{Endpoint: server.URL, CA: crt, Certificate: crt, PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))})
	for _, kind := range []string{"docker", "kubernetes"} {
		c, err := vault.Decode(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		if err := configureClientTLS(&http.Client{Transport: tr}, c); err != nil || len(tr.TLSClientConfig.Certificates) != 1 || tr.TLSClientConfig.RootCAs == nil {
			t.Fatal("invalid client TLS configuration")
		}
	}
}
