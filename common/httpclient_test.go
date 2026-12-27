package common

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type echTestTransport func(*http.Request) (*http.Response, error)

func (f echTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProxyHostHonorsSSRFPolicy(t *testing.T) {
	old := GetAllowHTTPPrivate()
	SetAllowHTTPPrivate(false)
	t.Cleanup(func() { SetAllowHTTPPrivate(old) })
	for _, proxy := range []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:1080", "socks5://10.0.0.1:1080", "socks5://169.254.169.254:1080"} {
		if _, err := NewHTTPClient(HTTPClientConfig{TimeoutSec: 1, ProxyURL: proxy}); err == nil {
			t.Errorf("%s: private or metadata proxy was accepted", proxy)
		}
	}
	SetAllowHTTPPrivate(true)
	if _, err := NewHTTPClient(HTTPClientConfig{TimeoutSec: 1, ProxyURL: "socks5://127.0.0.1:1080"}); err != nil {
		t.Fatalf("private proxy rejected after opt-in: %v", err)
	}
	if _, err := NewHTTPClient(HTTPClientConfig{TimeoutSec: 1, ProxyURL: "socks5://169.254.169.254:1080"}); err == nil {
		t.Fatal("metadata proxy accepted after private opt-in")
	}
}

func TestECHFallsBackWithoutRepeatingSentChanges(t *testing.T) {
	disconnected := io.ErrUnexpectedEOF
	rejected := &url.Error{Op: "Post", Err: &tls.ECHRejectionError{}}
	for _, tc := range []struct {
		name   string
		method string
		err    error
		sent   bool
		retry  bool
	}{
		{"lost POST response", http.MethodPost, disconnected, true, false},
		{"unknown POST transport error", http.MethodPost, disconnected, false, false},
		{"ECH rejected before upload", http.MethodPost, rejected, false, true},
		{"ECH rejected after a redirect", http.MethodPost, rejected, true, false},
		{"retry download", http.MethodGet, disconnected, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.method, "https://example.invalid", strings.NewReader("fixture-body"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(req.Body); err != nil {
				t.Fatal(err)
			}
			req.Body.Close()
			calls := 0
			client := &http.Client{Transport: echTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				body, err := io.ReadAll(req.Body)
				req.Body.Close()
				if err != nil || string(body) != "fixture-body" {
					t.Fatalf("retry did not reopen the request body: %v", err)
				}
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			})}
			resp, err := retryWithoutECH(client, req, tc.err, tc.sent)
			if tc.retry {
				if calls != 1 || resp == nil || err != nil {
					t.Fatalf("expected a single fallback, got %d: %v", calls, err)
				}
				resp.Body.Close()
			} else if calls != 0 || resp != nil || !errors.Is(err, tc.err) {
				t.Fatalf("unexpected request replay or original error lost: %d (%v)", calls, err)
			}
		})
	}
}

func TestProxyDialerPreservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d := ssrfProxyDialer{dial: func(got context.Context, network, addr string) (net.Conn, error) {
		if got != ctx || network != "tcp" || addr != "localhost:1080" {
			t.Fatal("proxy dial arguments changed")
		}
		return nil, got.Err()
	}}
	if _, err := d.DialContext(ctx, "tcp", "localhost:1080"); !errors.Is(err, context.Canceled) {
		t.Fatalf("dial: %v", err)
	}
}
