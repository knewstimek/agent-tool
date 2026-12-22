package httpreq

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"agent-tool/internal/vault"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/oauth2/jwt"
)

func localEndpoint(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case vault.VMware, vault.Synology, vault.WebDAV, vault.OAuth2, vault.Bitwarden, vault.Docker, vault.Kubernetes, vault.S3, vault.GitLab, vault.GitHub, vault.API:
		return true
	}
	return false
}

func checkOrigin(req *http.Request, kind string, c vault.Credentials) error {
	u := req.URL
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Host == "" || req.Host != u.Host || u.Opaque != "" {
		return fmt.Errorf("vault requests require an HTTPS URL without user info or fragment")
	}
	if origin := "https://" + u.Host; kind != vault.Cloudflare && !slices.Contains(c.Origins(), origin) {
		return fmt.Errorf("request does not match profile origin: %s is not registered as an endpoint of this profile; see tools/credential_vault", origin)
	}
	return nil
}

func configureClientTLS(client *http.Client, c vault.Credentials) error {
	t, ok := client.Transport.(*http.Transport)
	if !ok {
		return fmt.Errorf("expected HTTPS transport")
	}
	cfg := t.TLSClientConfig.Clone()
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if c.CA != "" {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(c.CA)) {
			return fmt.Errorf("invalid CA")
		}
	}
	if c.Certificate != "" {
		cert, err := tls.X509KeyPair([]byte(c.Certificate), []byte(c.PrivateKey))
		if err != nil {
			return fmt.Errorf("invalid TLS key pair")
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	t.TLSClientConfig = cfg
	return nil
}

func accessToken(ctx context.Context, client *http.Client, kind string, c vault.Credentials, profile string) (string, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
	var source oauth2.TokenSource
	if kind == vault.OAuth2 || kind == vault.Bitwarden {
		return grantToken(ctx, kind, c, profile)
	}
	if kind == vault.GCP {
		cfg := jwt.Config{Email: c.User, PrivateKey: []byte(c.PrivateKey), Scopes: strings.Fields(c.Scope), TokenURL: "https://oauth2.googleapis.com/token"}
		source = cfg.TokenSource(ctx)
	} else {
		cfg := clientcredentials.Config{ClientID: c.AccessKeyID, ClientSecret: c.SecretAccessKey, TokenURL: "https://login.microsoftonline.com/" + c.Tenant + "/oauth2/v2.0/token", Scopes: []string{c.Scope}, AuthStyle: oauth2.AuthStyleInParams}
		source = cfg.TokenSource(ctx)
	}
	token, err := source.Token()
	if err != nil || token.AccessToken == "" {
		return "", fmt.Errorf("OAuth token request failed; check profile credentials and scope")
	}
	return token.AccessToken, nil
}

func signNCloud(req *http.Request, c vault.Credentials, now time.Time) []string {
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(c.SecretAccessKey))
	fmt.Fprintf(mac, "%s %s\n%s\n%s", req.Method, req.URL.RequestURI(), ts, c.AccessKeyID)
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	req.Header.Set("X-NCP-APIGW-TIMESTAMP", ts)
	req.Header.Set("X-NCP-IAM-ACCESS-KEY", c.AccessKeyID)
	req.Header.Set("X-NCP-APIGW-SIGNATURE-V2", signature)
	return []string{signature, c.AccessKeyID, c.SecretAccessKey}
}

func signOCI(req *http.Request, c vault.Credentials, body string, now time.Time) error {
	key, err := vault.SigningKey(c.PrivateKey)
	if err != nil {
		return err
	}
	req.Header.Set("Date", now.UTC().Format(http.TimeFormat))
	req.Header.Del("X-Date")
	names := "(request-target) host date"
	message := "(request-target): " + strings.ToLower(req.Method) + " " + req.URL.RequestURI() + "\nhost: " + req.Host + "\ndate: " + req.Header.Get("Date")
	switch req.Method {
	case "PUT", "POST", "PATCH":
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", defaultContentType)
		}
		digest := sha256.Sum256([]byte(body))
		hash := base64.StdEncoding.EncodeToString(digest[:])
		req.Header.Set("X-Content-Sha256", hash)
		names += " x-content-sha256 content-type content-length"
		message += fmt.Sprintf("\nx-content-sha256: %s\ncontent-type: %s\ncontent-length: %d", hash, req.Header.Get("Content-Type"), len(body))
	}
	digest := sha256.Sum256([]byte(message))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return fmt.Errorf("OCI signing failed")
	}
	req.Header.Set("Authorization", fmt.Sprintf(`Signature version="1",keyId="%s",algorithm="rsa-sha256",headers="%s",signature="%s"`, c.AccessKeyID, names, base64.StdEncoding.EncodeToString(sig)))
	return nil
}
