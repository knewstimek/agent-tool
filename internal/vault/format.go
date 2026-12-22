package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// kindInfo describes one profile kind and the JSON that --input and --stdin
// take for it. The CLI help, import errors and agent help all print it.
type kindInfo struct {
	name     string
	example  string // required fields with placeholder values
	optional string
	note     string
}

var kinds = []kindInfo{
	{SSH, `{"host":"HOST","user":"USER","password":"PASSWORD"}`,
		"port, private_key, passphrase, use_agent, host_key_check, remote_root, remote_shell, jump_host, jump_port, jump_user, jump_password, jump_private_key, jump_passphrase",
		"Leave out password when private_key or use_agent is set."},
	{MySQL, `{"host":"HOST","user":"USER","password":"PASSWORD"}`, "port, database, tls, ssh_profile", ""},
	{Redis, `{"host":"HOST"}`, "port, user, password, database, tls, ssh_profile", ""},
	{MongoDB, `{"host":"HOST","user":"USER","password":"PASSWORD","database":"DATABASE"}`, "port, auth_source, tls, ssh_profile", ""},
	{Postgres, `{"host":"HOST","user":"USER","password":"PASSWORD","database":"DATABASE"}`, "port, tls, ssh_profile", ""},
	{MSSQL, `{"host":"HOST","user":"USER","password":"PASSWORD","database":"DATABASE"}`, "port, tls, ssh_profile", ""},
	{Oracle, `{"host":"HOST","user":"USER","password":"PASSWORD","database":"SERVICE_NAME"}`, "port, tls, ssh_profile", ""},
	{SMB, `{"host":"HOST","share":"SHARE","user":"USER","password":"PASSWORD"}`, "port, domain, ssh_profile", ""},
	{MQTT, `{"host":"HOST"}`, "port, user, password, tls, ssh_profile", ""},
	{AMQP, `{"host":"HOST","user":"USER","password":"PASSWORD"}`, "port, database, tls, ssh_profile", "database is the virtual host."},
	{Kafka, `{"host":"HOST"}`, "port, user, password, brokers, tls, ssh_profile", ""},
	{Webhook, `{"token":"SECRET_OF_16_BYTES_OR_MORE"}`, "auth, port", "auth is bearer or github."},
	{AWS, `{"service":"sts","region":"REGION","endpoint":"https://sts.REGION.amazonaws.com","access_key_id":"KEY_ID","secret_access_key":"SECRET"}`, "session_token, ssh_profile", ""},
	{GCP, `{"endpoint":"https://compute.googleapis.com","user":"SERVICE_ACCOUNT_EMAIL","private_key":"PEM"}`, "scope, ssh_profile",
		"endpoint takes several origins separated by commas. For a Google service account file use --service-account FILE instead of JSON."},
	{Azure, `{"tenant":"TENANT_ID","access_key_id":"CLIENT_ID","secret_access_key":"CLIENT_SECRET"}`, "endpoint, scope, ssh_profile", ""},
	{OCI, `{"endpoint":"https://iaas.REGION.oraclecloud.com","access_key_id":"TENANCY_OCID/USER_OCID/KEY_FINGERPRINT","private_key":"PEM"}`, "ssh_profile",
		"endpoint takes several origins separated by commas."},
	{NCloud, `{"access_key_id":"KEY_ID","secret_access_key":"SECRET"}`, "endpoint, ssh_profile", ""},
	{S3, `{"endpoint":"https://HOST","access_key_id":"KEY_ID","secret_access_key":"SECRET"}`, "region, session_token, ssh_profile", ""},
	{Cloudflare, `{"token":"TOKEN"}`, "ssh_profile", ""},
	{GitHub, `{"token":"TOKEN"}`, "endpoint, ssh_profile", ""},
	{GitLab, `{"token":"TOKEN"}`, "endpoint, ssh_profile", ""},
	{Docker, `{"endpoint":"https://HOST:PORT","certificate":"PEM","private_key":"PEM"}`, "ca, ssh_profile", ""},
	{Kubernetes, `{"endpoint":"https://HOST:PORT","token":"TOKEN"}`, "ca, certificate, private_key, ssh_profile",
		"Leave out token when certificate and private_key are set."},
	{API, `{"endpoint":"https://HOST","token":"TOKEN"}`, "auth, header, user, password, ssh_profile",
		"auth is bearer, api_key, custom_header, path_token or basic. basic takes user and password instead of token."},
	{OAuth2, `{"endpoint":"https://HOST","token_url":"https://ISSUER/token","access_key_id":"CLIENT_ID","secret_access_key":"CLIENT_SECRET"}`, "auth, scope, refresh_token, ssh_profile",
		"auth is client_credentials or refresh_token."},
	{WebDAV, `{"endpoint":"https://HOST","user":"USER","password":"PASSWORD"}`, "auth, token, ssh_profile",
		"With auth bearer use token instead of user and password."},
	{Telegram, `{"token":"BOT_ID:BOT_TOKEN"}`, "endpoint, ssh_profile", ""},
	{VMware, `{"endpoint":"https://HOST","user":"USER","password":"PASSWORD"}`, "ssh_profile", ""},
	{Synology, `{"endpoint":"https://HOST:PORT","user":"USER","password":"PASSWORD"}`, "ssh_profile", ""},
	{Bitwarden, `{"access_key_id":"CLIENT_ID","secret_access_key":"CLIENT_SECRET"}`, "endpoint, token_url, ssh_profile", ""},
}

// ImportRules applies to the JSON of every kind.
const ImportRules = `Pass one UTF-8 JSON object with --input FILE or --stdin. Write line breaks inside PEM text as \n.
Connection flags such as --endpoint and --key-file fill in what the JSON leaves out. Giving both with different values is an error.`

func ValidKind(kind string) bool {
	return slices.ContainsFunc(kinds, func(k kindInfo) bool { return k.name == kind })
}

func Kinds() []string {
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = k.name
	}
	return names
}

func unknownKind(kind string) error {
	return fmt.Errorf("unknown kind %q; use one of %s", kind, strings.Join(Kinds(), ", "))
}

func (k kindInfo) format() string {
	text := k.example + " optional: " + k.optional + "."
	if k.note != "" {
		text += " " + k.note
	}
	return text
}

// ImportFormats lists the import JSON of every kind, one per line.
func ImportFormats() string {
	var b strings.Builder
	for _, k := range kinds {
		fmt.Fprintf(&b, "%s: %s\n", k.name, k.format())
	}
	return b.String()
}

func importFormat(kind string) string {
	i := slices.IndexFunc(kinds, func(k kindInfo) bool { return k.name == kind })
	return "JSON for " + kind + ": " + kinds[i].format()
}

// parseCredentials reports what is wrong without quoting the input, which
// holds secrets. A field name is quoted because it is what has to be fixed.
func parseCredentials(payload []byte, c *Credentials) error {
	// PowerShell and Windows editors put a byte order mark before UTF-8 text.
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(payload, []byte("\xef\xbb\xbf"))))
	d.DisallowUnknownFields()
	err := d.Decode(c)
	if err == nil && d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid credential JSON: expected one object and nothing after it")
	}
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &syntax):
		return fmt.Errorf("invalid credential JSON: syntax error at byte %d", syntax.Offset)
	case errors.As(err, &mismatch):
		if mismatch.Field == "" {
			return fmt.Errorf("invalid credential JSON: expected an object")
		}
		return fmt.Errorf("invalid credential JSON: field %q must be of type %s", mismatch.Field, mismatch.Type)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("invalid credential JSON: the input is empty or incomplete")
	default:
		return fmt.Errorf("invalid credential JSON: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
}

// importCredentials decodes JSON over the values that flags stored in c. When
// that changes a flag the user typed, the two disagree and neither is known to
// be the intended one.
func importCredentials(payload []byte, c *Credentials, flags *flag.FlagSet) error {
	typed := map[string]string{}
	flags.Visit(func(f *flag.Flag) { typed[f.Name] = f.Value.String() })
	if err := parseCredentials(payload, c); err != nil {
		return err
	}
	var differing []string
	flags.Visit(func(f *flag.Flag) {
		if f.Value.String() != typed[f.Name] {
			differing = append(differing, "--"+f.Name)
		}
	})
	if len(differing) > 0 {
		return fmt.Errorf("the JSON has a different value for %s; give it in one place", strings.Join(differing, ", "))
	}
	return nil
}
