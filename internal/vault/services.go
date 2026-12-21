package vault

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/http/httpguts"
)

const (
	API        = "api"
	OCI        = "oci"
	NCloud     = "ncloud"
	Azure      = "azure"
	GCP        = "gcp"
	GitHub     = "github"
	GitLab     = "gitlab"
	S3         = "s3"
	Docker     = "docker"
	Kubernetes = "kubernetes"
	Redis      = "redis"
	MongoDB    = "mongodb"
	Webhook    = "webhook"
	Postgres   = "postgres"
	MSSQL      = "mssql"
	Oracle     = "oracle"
)

func IsSQL(k string) bool { return k == MongoDB || k == Postgres || k == MSSQL || k == Oracle }
func IsHTTP(k string) bool {
	switch k {
	case Telegram, VMware, Synology, Bitwarden, OAuth2, WebDAV, API, OCI, NCloud, Azure, GCP, GitHub, GitLab, S3, Docker, Kubernetes, AWS, Cloudflare:
		return true
	}
	return false
}

func loadAccount(path string, c *Credentials) error {
	data, err := readLocalFile(path)
	if err != nil {
		return err
	}
	defer clear(data)
	var account struct {
		Type  string
		Email string `json:"client_email"`
		Key   string `json:"private_key"`
	}
	if json.Unmarshal(data, &account) != nil || account.Type != "service_account" {
		return fmt.Errorf("expected Google service account JSON")
	}
	c.User, c.PrivateKey = account.Email, account.Key
	return nil
}

func SigningKey(s string) (*rsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(s))
	if b != nil {
		if k, e := x509.ParsePKCS1PrivateKey(b.Bytes); e == nil {
			return k, nil
		}
		if v, e := x509.ParsePKCS8PrivateKey(b.Bytes); e == nil {
			if k, ok := v.(*rsa.PrivateKey); ok {
				return k, nil
			}
		}
	}
	return nil, fmt.Errorf("expected unencrypted RSA private key PEM")
}

var ociID = regexp.MustCompile(`^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+/[a-fA-F0-9:]+$`)
var tenantID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

func validateHTTP(kind string, c *Credentials) error {
	if !IsHTTP(kind) {
		return fmt.Errorf("unknown profile kind")
	}
	if c.Endpoint == "" {
		switch kind {
		case Telegram:
			c.Endpoint = "https://api.telegram.org"
		case Bitwarden:
			c.Endpoint = "https://api.bitwarden.com"
		case GitHub:
			c.Endpoint = "https://api.github.com"
		case GitLab:
			c.Endpoint = "https://gitlab.com"
		case Azure:
			c.Endpoint = "https://management.azure.com"
		case NCloud:
			c.Endpoint = "https://ncloud.apigw.ntruss.com"
		}
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.TrimSuffix(c.Endpoint, "/") != "https://"+u.Host {
		return fmt.Errorf("endpoint must be an HTTPS origin without path, query or credentials")
	}
	c.Endpoint = "https://" + u.Host
	host := u.Hostname()
	token := func() error {
		if c.Token == "" || strings.TrimSpace(c.Token) != c.Token || !httpguts.ValidHeaderFieldValue(c.Token) || len(c.Token) > 32768 {
			return fmt.Errorf("missing or invalid token")
		}
		return nil
	}
	switch kind {
	case Telegram, VMware, Synology, Bitwarden, OAuth2, WebDAV:
		return validateService(kind, c)
	case API:
		switch c.Auth {
		case "basic":
			if c.User == "" || strings.Contains(c.User, ":") || c.Password == "" || len(c.User)+len(c.Password) > 32768 {
				return fmt.Errorf("invalid Basic username or password")
			}
			return nil
		case "api_key", "custom_header":
			if c.Auth == "api_key" && c.Header == "" {
				c.Header = "X-API-Key"
			}
			if !httpguts.ValidHeaderFieldName(c.Header) {
				return fmt.Errorf("invalid header name")
			}
			switch strings.ToLower(c.Header) {
			case "host", "content-length", "transfer-encoding", "connection", "upgrade", "trailer", "te", "proxy-authorization", "proxy-connection", "expect":
				return fmt.Errorf("reserved header")
			}
		case "path_token":
			if strings.ContainsAny(c.Token, "/?#%\\") || c.Token == "." || c.Token == ".." {
				return fmt.Errorf("expected a single token segment")
			}
		case "", "bearer":
			c.Auth = "bearer"
		default:
			return fmt.Errorf("unknown API authentication mode")
		}
		return token()
	case GitHub, GitLab:
		return token()
	case Docker, Kubernetes:
		if c.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CA)) {
			return fmt.Errorf("invalid CA PEM")
		}
		if kind == Kubernetes && c.PrivateKey == "" && c.Certificate == "" {
			return token()
		}
		if _, err := tls.X509KeyPair([]byte(c.Certificate), []byte(c.PrivateKey)); err != nil || c.Token != "" {
			return fmt.Errorf("expected matching client certificate and key only")
		}
	case GCP, OCI:
		if kind == GCP {
			if !strings.HasSuffix(host, ".googleapis.com") || c.User == "" || c.Scope == "" {
				return fmt.Errorf("GCP needs a googleapis.com endpoint, service account and scope")
			}
		} else if !strings.HasSuffix(host, ".oraclecloud.com") || !ociID.MatchString(c.AccessKeyID) {
			return fmt.Errorf("OCI needs an oraclecloud.com endpoint and tenancy/user/fingerprint")
		}
		_, err := SigningKey(c.PrivateKey)
		return err
	case S3, NCloud, Azure:
		if c.AccessKeyID == "" || c.SecretAccessKey == "" || !httpguts.ValidHeaderFieldValue(c.AccessKeyID) || !httpguts.ValidHeaderFieldValue(c.SessionToken) {
			return fmt.Errorf("missing or invalid access credentials")
		}
		if kind == S3 && !awsLabel.MatchString(c.Region) {
			return fmt.Errorf("invalid signing region")
		}
		if kind == NCloud && !strings.HasSuffix(host, ".ntruss.com") {
			return fmt.Errorf("expected Ncloud ntruss.com gateway")
		}
		if kind == Azure {
			if !tenantID.MatchString(c.Tenant) {
				return fmt.Errorf("invalid Azure tenant")
			}
			if c.Scope == "" {
				c.Scope = c.Endpoint + "/.default"
			}
			if !strings.HasSuffix(c.Scope, "/.default") {
				return fmt.Errorf("expected Azure resource /.default scope")
			}
		}
	}
	return nil
}
