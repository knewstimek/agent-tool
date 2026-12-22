package vault

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

const cliUsage = `agent-tool vault init [--passphrase]
agent-tool vault unlock [--duration 8h]  (only for passphrase vaults)
agent-tool vault list [KIND]
agent-tool vault import-ssh [--suffix=-vault]
agent-tool vault put KIND NAME [--revision N] [--description TEXT] [--alias NAME] [--tag TAG] [connection flags]
agent-tool vault metadata KIND NAME --revision N [--description TEXT] [--alias NAME] [--tag TAG]
agent-tool vault history KIND NAME
agent-tool vault delete KIND NAME --revision N

Credentials are prompted without echo. To import credential JSON instead, use --input FILE or --stdin.
By default the vault uses a local key and opens automatically.
Run "agent-tool vault put KIND NAME --help" for connection flags and JSON fields. Only use non-secret text in metadata.
Replacing credentials keeps the profile metadata when no metadata flags are supplied.
The metadata command replaces description, aliases, and tags, leaving credentials intact.`

func RunCLI(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprintf(os.Stdout, "%s\nKinds: %s\n", cliUsage, strings.Join(Kinds(), ", "))
		return nil
	}
	path, err := Path()
	if err != nil {
		return err
	}
	switch command := args[0]; command {
	case "init":
		if len(args) == 1 {
			if err := initAutomaticStore(ctx, path); err != nil {
				return err
			}
			fmt.Fprintln(os.Stdout, "Vault initialized.")
			return nil
		}
		if len(args) != 2 || args[1] != "--passphrase" {
			return fmt.Errorf("usage: agent-tool vault init [--passphrase]")
		}
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("vault already exists")
		}
		password, err := readHidden("New vault passphrase")
		if err != nil {
			return err
		}
		defer clear(password)
		if len(password) < 14 {
			return fmt.Errorf("use a vault passphrase of at least 14 bytes")
		}
		confirm, err := readHidden("Confirm vault passphrase")
		if err != nil {
			return err
		}
		defer clear(confirm)
		if !bytes.Equal(password, confirm) {
			return fmt.Errorf("passphrases do not match")
		}
		if err := initStore(ctx, path, password); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Vault initialized.")
		return nil
	case "unlock":
		flags := flag.NewFlagSet("vault unlock", flag.ContinueOnError)
		duration := flags.Duration("duration", 8*time.Hour, "Unlock duration, from 1m to 24h")
		if err := flags.Parse(args[1:]); err != nil {
			return flagError(err)
		}
		if flags.NArg() != 0 || *duration < time.Minute || *duration > 24*time.Hour {
			return fmt.Errorf("unlock duration must be between 1m and 24h")
		}
		store, err := open(path, "ro")
		if err != nil {
			return err
		}
		defer store.Close()
		automatic, err := store.automaticKey(ctx)
		if err != nil {
			return err
		}
		if automatic != nil {
			fmt.Fprintln(os.Stdout, "This vault opens automatically.")
			return nil
		}
		key, err := promptUnlock(ctx, store)
		if err != nil {
			return err
		}
		session, cancel := context.WithTimeout(ctx, *duration)
		defer cancel()
		return serve(session, store, key, func() {
			fmt.Fprintf(os.Stdout, "Vault unlocked for up to %s. Press Ctrl+C to lock.\n", *duration)
		})
	case "list":
		kind := ""
		if len(args) == 2 {
			kind = args[1]
		}
		if len(args) > 2 {
			return fmt.Errorf("usage: agent-tool vault list [KIND]")
		}
		if kind != "" && !ValidKind(kind) {
			return unknownKind(kind)
		}
		store, err := open(path, "ro")
		if err != nil {
			return err
		}
		defer store.Close()
		list, err := store.Profiles(ctx, kind, false)
		if err != nil {
			return err
		}
		return printJSON(list)
	case "put", "metadata", "history", "delete":
		if len(args) < 3 || !validName(args[2]) {
			return fmt.Errorf("usage: agent-tool vault %s KIND NAME", command)
		}
		if !ValidKind(args[1]) {
			return unknownKind(args[1])
		}
		// Without NAME, a flag such as --help would become the name and the
		// command would wait for a password. Only put refuses it, so a profile
		// already stored under such a name can still be deleted.
		if command == "put" && strings.HasPrefix(args[2], "-") {
			return fmt.Errorf("NAME is missing before %s; usage: agent-tool vault put %s NAME [flags], and agent-tool vault put %s NAME --help lists the flags", args[2], args[1], args[1])
		}
		profile := Profile{Kind: args[1], Name: args[2]}
		if command == "history" {
			if len(args) != 3 {
				return fmt.Errorf("usage: agent-tool vault history KIND NAME")
			}
			store, err := open(path, "ro")
			if err != nil {
				return err
			}
			defer store.Close()
			history, err := store.history(ctx, profile.Kind, profile.Name)
			if err != nil {
				return err
			}
			return printJSON(history)
		}
		return changeProfile(ctx, path, command, profile, args[3:])
	default:
		return fmt.Errorf("unknown vault command; run agent-tool vault help")
	}
}

type stringsFlag []string

func (s *stringsFlag) Set(value string) error { *s = append(*s, value); return nil }
func (s *stringsFlag) String() string         { return strings.Join(*s, ", ") }

// originsFlag collects repeated origins into one comma-separated endpoint.
type originsFlag string

func (o *originsFlag) String() string { return string(*o) }
func (o *originsFlag) Set(value string) error {
	if *o != "" {
		value = string(*o) + "," + value
	}
	*o = originsFlag(value)
	return nil
}

// contentFlag stores the content of the named file, so an import can compare
// and fill it like any other field.
type contentFlag string

func (f *contentFlag) String() string { return string(*f) }
func (f *contentFlag) Set(path string) error {
	data, err := readLocalFile(path)
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) == 0 {
		return fmt.Errorf("the file is empty")
	}
	*f = contentFlag(data)
	return nil
}

type accountFlag Credentials

func (a *accountFlag) String() string        { return a.User + "\n" + a.PrivateKey }
func (a *accountFlag) Set(path string) error { return loadAccount(path, (*Credentials)(a)) }

// secretPrompts selects optional secrets to ask for at the terminal.
type secretPrompts struct{ passphrase, jumpPassphrase, password bool }

func changeProfile(ctx context.Context, path, operation string, p Profile, args []string) error {
	flags := flag.NewFlagSet("vault "+operation, flag.ContinueOnError)
	expected := flags.Int64("revision", 0, "Expected revision; 0 creates a new profile")
	if operation != "delete" {
		flags.StringVar(&p.Description, "description", "", "Searchable profile description")
		flags.Var((*stringsFlag)(&p.Aliases), "alias", "Searchable alias; repeat for multiple")
		flags.Var((*stringsFlag)(&p.Tags), "tag", "Searchable tag; repeat for multiple")
	}
	var c Credentials
	var ask secretPrompts
	var importPath string
	var bwItem, fromStdin bool
	if operation == "put" {
		flags.StringVar(&importPath, "input", "", "Import credential JSON from an existing file")
		flags.BoolVar(&bwItem, "bw-item-stdin", false, "Read one Bitwarden login item from stdin")
		flags.BoolVar(&fromStdin, "stdin", false, "Import credential JSON from standard input")
		connectionFlags(flags, p.Kind, &c, &ask)
		flags.Usage = func() {
			fmt.Fprintf(flags.Output(), "Usage of vault put %s NAME:\n", p.Kind)
			flags.PrintDefaults()
			fmt.Fprintf(flags.Output(), "\n%s\n%s\n", ImportRules, importFormat(p.Kind))
		}
	}
	if err := flags.Parse(args); err != nil {
		return flagError(err)
	}
	if flags.NArg() != 0 || *expected < 0 || (operation != "put" && *expected == 0) {
		return fmt.Errorf("set --revision to the current revision for edits, replacements, and deletion")
	}
	if bwItem && (fromStdin || importPath != "") {
		return fmt.Errorf("choose one credential source")
	}
	if fromStdin && importPath != "" {
		return fmt.Errorf("choose either --input or --stdin")
	}
	fromJSON := fromStdin || importPath != ""
	if fromJSON && ask != (secretPrompts{}) {
		return fmt.Errorf("--key-passphrase, --jump-key-passphrase and --with-password ask at a terminal; for an import put passphrase, jump_passphrase or password in the JSON")
	}
	store, err := open(path, "rw")
	if errors.Is(err, ErrUninitialized) && operation == "put" {
		if err := initAutomaticStore(ctx, path); err != nil {
			return err
		}
		store, err = open(path, "rw")
	}
	if err != nil {
		return err
	}
	defer store.Close()
	key, err := keyForWrite(ctx, store)
	if err != nil {
		return err
	}

	var payload []byte
	if operation == "put" {
		switch {
		case bwItem:
			err = readLogin(os.Stdin, p.Kind, &c)
		case fromJSON:
			var raw []byte
			if fromStdin {
				raw, err = readBounded(os.Stdin)
			} else {
				raw, err = readLocalFile(importPath)
			}
			if err != nil {
				return err
			}
			defer clear(raw)
			err = importCredentials(raw, &c, flags)
		default:
			err = collectCredentials(p.Kind, &c, ask)
		}
		if err == nil {
			payload, err = json.Marshal(c)
		}
		defer func() { clear(payload) }()
		if err == nil {
			_, err = Decode(p.Kind, payload)
		}
		if err != nil && fromJSON {
			return fmt.Errorf("%w\n%s", err, importFormat(p.Kind))
		}
		if err != nil {
			return err
		}
	}
	p.Revision, err = store.update(ctx, key, p, *expected, payload, operation)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"kind": p.Kind, "connection_profile": p.Name, "revision": p.Revision})
}

// connectionFlags registers the flags of a kind. Each one writes to c, so c
// holds the defaults before parsing.
func connectionFlags(flags *flag.FlagSet, kind string, c *Credentials, ask *secretPrompts) {
	if IsSQL(kind) || kind == Redis || kind == MySQL || IsProtocol(kind) || IsHTTP(kind) {
		flags.StringVar(&c.SSHProfile, "ssh-profile", "", "SSH profile for TCP forwarding")
	}
	if kind == MongoDB {
		flags.StringVar(&c.AuthSource, "auth-source", "", "MongoDB authentication database (defaults to selected database)")
	}
	switch kind {
	case Webhook:
		flags.IntVar(&c.Port, "port", 0, "Loopback receiver port, default automatic")
		flags.StringVar(&c.Auth, "auth", "bearer", "bearer or github HMAC-SHA256")
	case SMB, MQTT, AMQP, Kafka, SSH, MySQL, Redis, MongoDB, Postgres, MSSQL, Oracle:
		flags.StringVar(&c.Host, "host", "", "Server hostname or IP address")
		flags.IntVar(&c.Port, "port", 0, "Server port")
		flags.StringVar(&c.User, "user", "", "Server username")
	}
	switch kind {
	case SSH:
		flags.Var((*contentFlag)(&c.PrivateKey), "key-file", "Import private key bytes from `FILE`")
		flags.BoolVar(&ask.passphrase, "key-passphrase", false, "Prompt for private key passphrase")
		flags.BoolVar(&ask.password, "with-password", false, "Prompt for password even when using a key or agent")
		flags.BoolVar(&c.UseAgent, "use-agent", false, "Use the local SSH agent")
		flags.StringVar(&c.HostKeyCheck, "host-key-check", "tofu", "strict or tofu host key verification")
		flags.StringVar(&c.RemoteRoot, "remote-root", "", "Default remote directory")
		flags.StringVar(&c.RemoteShell, "remote-shell", "", "Default remote shell")
		flags.StringVar(&c.JumpHost, "jump-host", "", "ProxyJump host")
		flags.IntVar(&c.JumpPort, "jump-port", 0, "ProxyJump port")
		flags.StringVar(&c.JumpUser, "jump-user", "", "ProxyJump user")
		flags.Var((*contentFlag)(&c.JumpPrivateKey), "jump-key-file", "Import ProxyJump private key bytes from `FILE`")
		flags.BoolVar(&ask.jumpPassphrase, "jump-key-passphrase", false, "Prompt for ProxyJump key passphrase")
	case MySQL, Redis, MongoDB, Postgres, MSSQL, Oracle, MQTT, AMQP, Kafka:
		c.TLS = new(bool)
		flags.BoolVar(c.TLS, "tls", true, "Use verified TLS")
		switch kind {
		case MQTT:
		case Kafka:
			flags.StringVar(&c.Brokers, "brokers", "", "Additional allowed broker host:port pairs separated by commas")
		case AMQP:
			flags.StringVar(&c.Database, "vhost", "/", "AMQP virtual host")
		default:
			flags.StringVar(&c.Database, "database", "", "Default database name")
		}
	case SMB:
		flags.StringVar(&c.Share, "share", "", "SMB share name")
		flags.StringVar(&c.Domain, "domain", "", "Windows domain")
	case AWS:
		flags.StringVar(&c.Service, "service", "", "AWS signing service, for example sts")
		flags.StringVar(&c.Region, "region", "", "AWS signing region")
		flags.StringVar(&c.Endpoint, "endpoint", "", "Fixed AWS HTTPS origin")
	case Telegram, VMware, Synology, Bitwarden, OAuth2, WebDAV, API, OCI, NCloud, GCP, Azure, S3, Docker, Kubernetes, GitLab, GitHub:
		if multiOrigin(kind) {
			flags.Var((*originsFlag)(&c.Endpoint), "endpoint", "Fixed HTTPS `ORIGIN`; repeat for each service")
		} else {
			flags.StringVar(&c.Endpoint, "endpoint", "", "Fixed HTTPS origin")
		}
		switch kind {
		case OAuth2, Bitwarden:
			flags.StringVar(&c.TokenURL, "token-url", "", "HTTPS token issuer URL")
			if kind == OAuth2 {
				flags.StringVar(&c.Scope, "scope", "", "Space-separated scopes")
				flags.StringVar(&c.Auth, "grant", "client_credentials", "client_credentials or refresh_token")
			}
		case WebDAV:
			flags.StringVar(&c.Auth, "auth", "basic", "basic or bearer")
		case API:
			flags.StringVar(&c.Auth, "auth", "bearer", "bearer, basic, api_key, path_token or custom_header")
			flags.StringVar(&c.Header, "header", "", "API key or custom header name")
		case OCI:
			flags.Var((*contentFlag)(&c.PrivateKey), "key-file", "RSA signing key PEM `FILE`")
		case GCP:
			flags.Var((*accountFlag)(c), "service-account", "Service account JSON `FILE`")
			flags.StringVar(&c.Scope, "scope", "https://www.googleapis.com/auth/cloud-platform", "OAuth scopes separated by spaces")
		case Azure:
			flags.StringVar(&c.Scope, "scope", "", "Resource /.default scope (defaults to endpoint + /.default)")
		case S3:
			flags.StringVar(&c.Region, "region", "us-east-1", "Signing region")
		case Docker, Kubernetes:
			flags.Var((*contentFlag)(&c.CA), "ca-file", "Server CA PEM `FILE`")
			flags.Var((*contentFlag)(&c.Certificate), "cert-file", "Client certificate PEM `FILE`")
			flags.Var((*contentFlag)(&c.PrivateKey), "key-file", "Client key PEM `FILE`")
		}
	}
}

func collectCredentials(kind string, c *Credentials, ask secretPrompts) error {
	var err error
	prompt := func(label string, dest *string) {
		if err != nil {
			return
		}
		value, readErr := readHidden(label)
		err = readErr
		*dest = string(value)
		clear(value)
	}
	switch kind {
	case SSH:
		if ask.passphrase {
			prompt("SSH key passphrase", &c.Passphrase)
		}
		if ask.jumpPassphrase {
			prompt("ProxyJump key passphrase", &c.JumpPassphrase)
		}
		if ask.password || (c.PrivateKey == "" && !c.UseAgent) {
			prompt("SSH password", &c.Password)
		}
		if c.JumpHost != "" && c.JumpPrivateKey == "" && !c.UseAgent {
			prompt("ProxyJump password (empty to reuse SSH authentication)", &c.JumpPassword)
		}
	case MySQL:
		prompt("MySQL password", &c.Password)
	case Redis, MongoDB, Postgres, MSSQL, Oracle:
		prompt("Database password", &c.Password)
	case API:
		if c.Auth == "basic" {
			prompt("Username", &c.User)
			prompt("Password", &c.Password)
		} else {
			prompt("Token or header value", &c.Token)
		}
	case OAuth2, Bitwarden:
		prompt("OAuth client ID", &c.AccessKeyID)
		prompt("OAuth client secret", &c.SecretAccessKey)
		if c.Auth == "refresh_token" {
			prompt("Refresh token", &c.RefreshToken)
		}
	case VMware, Synology, WebDAV:
		if kind == WebDAV && c.Auth == "bearer" {
			prompt("Bearer token", &c.Token)
		} else {
			prompt("Username", &c.User)
			prompt("Password", &c.Password)
		}
	case SMB, MQTT, AMQP, Kafka:
		if c.User != "" {
			prompt("Password", &c.Password)
		}
	case Webhook, Telegram, GitHub, GitLab:
		prompt("API token", &c.Token)
	case Kubernetes:
		if c.PrivateKey == "" {
			prompt("Service account token", &c.Token)
		}
	case OCI:
		prompt("Tenancy OCID/user OCID/key fingerprint", &c.AccessKeyID)
	case NCloud, S3:
		prompt("Access key ID", &c.AccessKeyID)
		prompt("Secret key", &c.SecretAccessKey)
		if kind == S3 {
			prompt("Optional session token", &c.SessionToken)
		}
	case Azure:
		prompt("Tenant ID", &c.Tenant)
		prompt("Client ID", &c.AccessKeyID)
		prompt("Client secret", &c.SecretAccessKey)
	case Cloudflare:
		prompt("Cloudflare API token", &c.Token)
	case AWS:
		prompt("AWS access key ID", &c.AccessKeyID)
		prompt("AWS secret access key", &c.SecretAccessKey)
		prompt("AWS session token (empty for long-term keys)", &c.SessionToken)
	}
	return err
}

func readBounded(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPayload+1))
	if err != nil || len(data) > maxPayload {
		clear(data)
		return nil, fmt.Errorf("cannot read credential input or input exceeds 256 KiB")
	}
	return data, nil
}

func readLocalFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open credential input file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("credential input file must be a regular file")
	}
	return readBounded(file)
}

func readHidden(label string) ([]byte, error) {
	terminal, err := openTerminal()
	if err != nil {
		return nil, fmt.Errorf("a local terminal is required for secret input")
	}
	defer terminal.Close()
	fmt.Fprintf(os.Stderr, "%s: ", label)
	value, err := term.ReadPassword(int(terminal.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("could not read secret from local terminal")
	}
	return value, nil
}

func promptUnlock(ctx context.Context, store *Store) (cipher.AEAD, error) {
	password, err := readHidden("Vault passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(password)
	return store.unlock(ctx, password)
}

func keyForWrite(ctx context.Context, store *Store) (cipher.AEAD, error) {
	key, err := store.automaticKey(ctx)
	if err != nil || key != nil {
		return key, err
	}
	return promptUnlock(ctx, store)
}

func flagError(err error) error {
	if err == flag.ErrHelp {
		return nil
	}
	return err
}

func printJSON(value any) error {
	return json.NewEncoder(os.Stdout).Encode(value)
}
