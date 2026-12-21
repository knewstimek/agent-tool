package vault

import (
	"encoding/json"
	"fmt"
	"golang.org/x/net/http/httpguts"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const (
	Telegram  = "telegram"
	VMware    = "vmware"
	Synology  = "synology"
	Bitwarden = "bitwarden"
	OAuth2    = "oauth2"
	WebDAV    = "webdav"
	SMB       = "smb"
	MQTT      = "mqtt"
	AMQP      = "amqp"
	Kafka     = "kafka"
)

func IsProtocol(k string) bool { return k == SMB || k == MQTT || k == AMQP || k == Kafka }

func validateProtocol(kind string, c *Credentials) error {
	if strings.TrimSpace(c.Host) == "" || c.Port < 0 || c.Port > 65535 || strings.ContainsAny(c.Host, "/@\\?#") {
		return fmt.Errorf("invalid host or port")
	}
	if kind == SMB {
		if c.Share == "" || strings.ContainsAny(c.Share, "/\\:") || c.Share == "." || c.Share == ".." || c.User == "" || c.Password == "" {
			return fmt.Errorf("SMB needs a share name, user and password")
		}
		if c.Port == 0 {
			c.Port = 445
		}
		return nil
	}
	if c.TLS == nil {
		secure := true
		c.TLS = &secure
	}
	if (c.User == "") != (c.Password == "") || kind == AMQP && c.User == "" {
		return fmt.Errorf("provide both user and password")
	}
	if c.Port == 0 {
		switch kind {
		case MQTT:
			c.Port = 1883
			if *c.TLS {
				c.Port = 8883
			}
		case AMQP:
			c.Port = 5672
			if *c.TLS {
				c.Port = 5671
			}
		case Kafka:
			c.Port = 9092
		}
	}
	if kind == AMQP && c.Database == "" {
		c.Database = "/"
	}
	return nil
}

var botToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

func validateService(kind string, c *Credentials) error {
	switch kind {
	case Telegram:
		if c.Endpoint != "https://api.telegram.org" || !botToken.MatchString(c.Token) {
			return fmt.Errorf("expected Telegram bot token and default endpoint")
		}
	case VMware, Synology, WebDAV:
		if kind == WebDAV && c.Auth == "bearer" {
			if c.Token == "" || !httpguts.ValidHeaderFieldValue(c.Token) || strings.ContainsAny(c.Token, " \t") {
				return fmt.Errorf("invalid bearer token")
			}
			return nil
		}
		if kind == WebDAV && c.Auth != "" && c.Auth != "basic" {
			return fmt.Errorf("expected basic or bearer")
		}
		if c.User == "" || c.Password == "" || strings.Contains(c.User, ":") {
			return fmt.Errorf("expected username and password")
		}
	case Bitwarden, OAuth2:
		if kind == Bitwarden {
			c.Auth = "client_credentials"
			c.Scope = "api.organization"
			switch c.Endpoint {
			case "https://api.bitwarden.com":
				c.TokenURL = "https://identity.bitwarden.com/connect/token"
			case "https://api.bitwarden.eu":
				c.TokenURL = "https://identity.bitwarden.eu/connect/token"
			}
		}
		u, err := url.Parse(c.TokenURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
			return fmt.Errorf("expected HTTPS token URL without credentials, query or fragment")
		}
		if c.Auth == "" {
			c.Auth = "client_credentials"
		}
		if c.AccessKeyID == "" {
			return fmt.Errorf("missing OAuth client ID")
		}
		switch c.Auth {
		case "client_credentials":
			if c.SecretAccessKey == "" {
				return fmt.Errorf("missing client secret")
			}
		case "refresh_token":
			if c.RefreshToken == "" {
				return fmt.Errorf("missing refresh token")
			}
		default:
			return fmt.Errorf("unsupported OAuth grant")
		}
	}
	return nil
}

func readLogin(r io.Reader, kind string, c *Credentials) error {
	data, err := readBounded(r)
	if err != nil {
		return err
	}
	defer clear(data)
	var item struct {
		Type  int
		Login struct{ Username, Password string }
	}
	if json.Unmarshal(data, &item) != nil || item.Type != 1 || item.Login.Password == "" {
		return fmt.Errorf("expected one Bitwarden login item")
	}
	user, pass := item.Login.Username, item.Login.Password
	switch kind {
	case SSH, MongoDB, Redis, MySQL, Oracle, MSSQL, Postgres, SMB, MQTT, AMQP, Kafka, VMware, Synology:
		c.User, c.Password = user, pass
	case API, WebDAV:
		if c.Auth == "basic" {
			c.User, c.Password = user, pass
		} else {
			c.Token = pass
		}
	case Telegram, GitLab, GitHub, Cloudflare:
		c.Token = pass
	case Bitwarden, OAuth2:
		c.AccessKeyID, c.SecretAccessKey = user, pass
	default:
		return fmt.Errorf("profile does not accept a login item")
	}
	return nil
}
