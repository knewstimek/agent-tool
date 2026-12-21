package httpreq

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"agent-tool/internal/vault"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func authorizeProfile(ctx context.Context, req *http.Request, input HTTPReqInput, client *http.Client) (func(string) string, func(), error) {
	kind := strings.ToLower(strings.TrimSpace(input.ProfileKind))
	if !vault.IsHTTP(kind) {
		return nil, nil, fmt.Errorf("expected HTTP profile_kind; see tools/credential_vault")
	}
	if input.ProxyURL != "" {
		return nil, nil, fmt.Errorf("proxy_url is unavailable for vault requests")
	}
	for name := range input.Headers {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "cookie", "vmware-api-session-id", "authorization", "proxy-authorization", "x-auth-key", "x-auth-email",
			"x-ncp-apigw-timestamp", "x-ncp-iam-access-key", "x-ncp-apigw-signature-v2", "private-token", "x-amz-security-token", "x-amz-date", "x-amz-content-sha256":
			return nil, nil, fmt.Errorf("authentication headers are managed by the vault profile")
		}
	}
	c, err := vault.Resolve(ctx, kind, strings.TrimSpace(input.ConnectionProfile))
	if err != nil {
		return nil, nil, err
	}
	if err := checkOrigin(req, kind, c); err != nil {
		return nil, nil, err
	}
	switch kind {
	case vault.Docker, vault.Kubernetes:
		if err := configureClientTLS(client, c); err != nil {
			return nil, nil, err
		}
	case vault.VMware, vault.Synology:
		return loginSession(ctx, client, req, kind, c)
	case vault.WebDAV:
		if err := checkDAV(req, c.Endpoint); err != nil {
			return nil, nil, err
		}
	case vault.GCP, vault.Azure, vault.Bitwarden, vault.OAuth2:
		c.Token, err = accessToken(ctx, client, kind, c)
		if err != nil {
			return nil, nil, err
		}
	}
	redact, err := signProfile(ctx, req, kind, c, input.Body, time.Now().UTC())
	return redact, nil, err
}

func signProfile(ctx context.Context, req *http.Request, kind string, c vault.Credentials, body string, now time.Time) (func(string) string, error) {
	if err := checkOrigin(req, kind, c); err != nil {
		return nil, err
	}
	var secrets []string
	switch kind {
	case vault.Cloudflare:
		if req.URL.Host != "api.cloudflare.com" || !strings.HasPrefix(path.Clean(req.URL.Path), "/client/v4/") {
			return nil, fmt.Errorf("Cloudflare profiles are restricted to https://api.cloudflare.com/client/v4/")
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
		secrets = []string{c.Token}
	case vault.Telegram, vault.OAuth2, vault.Bitwarden, vault.WebDAV, vault.API, vault.GitHub, vault.GitLab, vault.Azure, vault.GCP, vault.Kubernetes, vault.Docker:
		name, value := "Authorization", "Bearer "+c.Token
		switch {
		case kind == vault.Docker || kind == vault.Kubernetes && c.Certificate != "":
			return func(s string) string { return s }, nil
		case kind == vault.GitLab:
			name, value = "Private-Token", c.Token
		case kind == vault.Telegram || kind == vault.API && c.Auth == "path_token":
			if err := addPathToken(req, kind, c.Token); err != nil {
				return nil, err
			}
			secrets = tokenVariants(c.Token)
		case kind == vault.API && c.Auth == "basic" || kind == vault.WebDAV && c.Auth != "bearer":
			req.SetBasicAuth(c.User, c.Password)
			secrets = []string{strings.TrimPrefix(req.Header.Get(name), "Basic "), c.Password, c.User}
		case kind == vault.API && (c.Auth == "custom_header" || c.Auth == "api_key"):
			name, value = c.Header, c.Token
		}
		if secrets == nil {
			if _, ok := req.Header[http.CanonicalHeaderKey(name)]; ok {
				return nil, fmt.Errorf("profile header already supplied")
			}
			req.Header.Set(name, value)
			secrets = []string{c.Token}
		}
	case vault.NCloud:
		secrets = signNCloud(req, c, now)
	case vault.OCI:
		if err := signOCI(req, c, body, now); err != nil {
			return nil, err
		}
		auth := req.Header.Get("Authorization")
		_, sig, _ := strings.Cut(auth, `signature="`)
		secrets = []string{auth, strings.TrimSuffix(sig, `"`), c.AccessKeyID}
	case vault.S3, vault.AWS:
		if kind == vault.S3 {
			c.Service = "s3"
		}
		for param := range req.URL.Query() {
			switch strings.ToLower(param) {
			case "x-amz-credential", "x-amz-signature", "x-amz-security-token", "x-amz-algorithm":
				return nil, fmt.Errorf("AWS profile requests cannot carry presigned URL authentication")
			}
		}
		hash := sha256.Sum256([]byte(body))
		payloadHash := hex.EncodeToString(hash[:])
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
		signer := v4.NewSigner(func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = c.Service == "s3"
		})
		creds := aws.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}
		if err := signer.SignHTTP(ctx, creds, req, payloadHash, c.Service, c.Region, now); err != nil {
			return nil, fmt.Errorf("could not sign AWS request")
		}
		secrets = []string{c.SecretAccessKey, c.SessionToken, c.AccessKeyID, req.Header.Get("Authorization")}
	default:
		return nil, fmt.Errorf("unsupported HTTP profile kind")
	}
	return func(text string) string {
		for _, secret := range secrets {
			if secret != "" {
				text = strings.ReplaceAll(text, secret, "[redacted]")
			}
		}
		return text
	}, nil
}
