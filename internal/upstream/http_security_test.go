package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/testutil/testmcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/goleak"
)

type captureRoundTripper struct {
	authorization      string
	proxyAuthorization string
}

func (c *captureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.authorization = req.Header.Get("Authorization")
	c.proxyAuthorization = req.Header.Get("Proxy-Authorization")
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
}

func TestOriginScopedAuth_StripsOtherCredentials(t *testing.T) {
	t.Parallel()
	for _, token := range []string{"", "configured-token"} {
		for _, raw := range []string{"https://other.example/mcp", "http://example.com/mcp", "https://example.com:444/mcp"} {
			capture := &captureRoundTripper{}
			transport := &originScopedAuthTransport{base: capture, targetOrigin: "https://example.com", bearerToken: token}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer caller-token")
			req.Header.Set("Proxy-Authorization", "Basic caller-proxy")
			response, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if capture.authorization != "" || capture.proxyAuthorization != "" {
				t.Fatalf("credentials leaked to %s", raw)
			}
		}
	}
	capture := &captureRoundTripper{}
	transport := &originScopedAuthTransport{base: capture, targetOrigin: "https://example.com"}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer caller-token")
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if capture.authorization != "" {
		t.Fatal("caller token forwarded without configured credentials")
	}
}

func TestUpstreamAddressPolicy(t *testing.T) {
	t.Parallel()
	blocked := []string{"0.1.2.3", "10.0.0.1", "127.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "fc00::1", "fe80::1", "ff02::1", "64:ff9b::7f00:1", "2001::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1", "fe80::1%lo0", "invalid.example"}
	for _, ip := range blocked {
		if err := (upstreamAddressPolicy{}).control("tcp", net.JoinHostPort(ip, "443"), nil); err == nil {
			t.Errorf("unsafe address %s accepted", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"} {
		if err := (upstreamAddressPolicy{}).control("tcp", net.JoinHostPort(ip, "443"), nil); err != nil {
			t.Errorf("public address %s rejected: %v", ip, err)
		}
	}
	privatePolicy := upstreamAddressPolicy{allowPrivate: true}
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "::1", "192.168.1.1", "172.16.0.1", "fc00::1", "100.64.0.1"} {
		if err := privatePolicy.control("tcp", net.JoinHostPort(ip, "443"), nil); err != nil {
			t.Errorf("opt-in rejected %s: %v", ip, err)
		}
	}
	for _, ip := range []string{"169.254.169.254", "fe80::1", "224.0.0.1", "::ffff:127.0.0.1", "192.0.2.1"} {
		if err := privatePolicy.control("tcp", net.JoinHostPort(ip, "443"), nil); err == nil {
			t.Errorf("opt-in permitted unsafe special address %s", ip)
		}
	}
	for _, optIn := range []bool{false, true} {
		local := upstreamAddressPolicy{loopbackHTTP: true, allowPrivate: optIn}
		for _, ip := range []string{"127.0.0.1", "::1"} {
			if err := local.control("tcp", net.JoinHostPort(ip, "80"), nil); err != nil {
				t.Error(err)
			}
		}
		for _, ip := range []string{"8.8.8.8", "10.0.0.1", "169.254.169.254"} {
			if err := local.control("tcp", net.JoinHostPort(ip, "80"), nil); err == nil {
				t.Errorf("plaintext policy allowed %s", ip)
			}
		}
	}
	if err := privatePolicy.control("tcp", "missing-port", nil); err == nil {
		t.Fatal("malformed socket accepted")
	}
}

func TestUpstreamHTTPClient_RedirectPolicyAndTransport(t *testing.T) {
	t.Parallel()
	endpoint, err := ValidateEndpointURL("HTTPS://EXAMPLE.COM:443/mcp")
	if err != nil {
		t.Fatal(err)
	}
	client, transport := newUpstreamHTTPClient(endpoint, HTTPConfig{})
	defer transport.CloseIdleConnections()
	if transport.Proxy != nil || transport.DialContext == nil || transport.DialTLSContext != nil || transport == http.DefaultTransport {
		t.Fatal("transport bypasses direct peer policy")
	}
	if client.Timeout != 30*time.Second {
		t.Fatal("default timeout changed")
	}
	for _, test := range []struct {
		raw     string
		via     int
		allowed bool
	}{
		{"https://example.com/next", 1, true}, {"https://EXAMPLE.COM:443/next", 1, true},
		{"https://example.com/next", 5, false}, {"https://other.example/next", 1, false},
		{"https://example.com:444/next", 1, false}, {"http://example.com/next", 1, false},
		{"https://user:password@example.com/next", 1, false},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, test.raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := client.CheckRedirect(req, make([]*http.Request, test.via)); (got == nil) != test.allowed {
			t.Errorf("redirect %s via%d: %v", test.raw, test.via, got)
		}
	}
	for _, test := range []struct{ raw, want string }{
		{"http://LOCALHOST:80/path", "http://localhost"},
		{"https://[2001:4860::1]:443/path", "https://[2001:4860::1]"},
		{"https://[2001:4860::1]:8443/path", "https://[2001:4860::1]:8443"},
	} {
		u, err := url.Parse(test.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := endpointOrigin(u); got != test.want {
			t.Errorf("origin=%q want%q", got, test.want)
		}
	}
}

func TestConnectHTTP_RealMCPAndRedirects(t *testing.T) {
	defer goleak.VerifyNone(t)
	harness := testmcp.New()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return harness.Server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	var authFailures atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer upstream-token" {
			authFailures.Add(1)
		}
		if req.URL.Path == "/redirect" {
			http.Redirect(w, req, "/mcp", http.StatusTemporaryRedirect)
			return
		}
		handler.ServeHTTP(w, req)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := ConnectHTTP(ctx, HTTPConfig{Endpoint: server.URL + "/redirect", BearerToken: "upstream-token", Timeout: 2 * time.Second}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	tools, err := client.ListTools(ctx)
	if err != nil || len(tools) == 0 {
		t.Fatalf("list tools: %v, %v", tools, err)
	}
	result, err := client.CallTool(ctx, "echo", json.RawMessage(`{"message":"hello"}`))
	if err != nil || result.IsError || harness.CallCount("echo") != 1 {
		t.Fatalf("call: %v, %v", result, err)
	}
	if authFailures.Load() != 0 {
		t.Fatal("same-origin configured authentication missing")
	}
}

func TestConnectHTTP_BlocksCrossOriginRedirect(t *testing.T) {
	var leaked atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { leaked.Add(1); w.WriteHeader(http.StatusOK) }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, err := ConnectHTTP(ctx, HTTPConfig{Endpoint: server.URL, BearerToken: "upstream-token", Timeout: time.Second}, Options{})
	if client != nil {
		_ = client.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("unexpected result: %v", err)
	}
	if leaked.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func TestUpstreamHTTPClient_PrivateTLSOptInAndVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	endpoint, err := ValidateEndpointURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, allow := range []bool{false, true} {
		client, transport := newUpstreamHTTPClient(endpoint, HTTPConfig{AllowPrivateUpstream: allow, Timeout: time.Second})
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		response, requestErr := client.Get(server.URL)
		if response != nil {
			_ = response.Body.Close()
		}
		transport.CloseIdleConnections()
		if (requestErr == nil) != allow {
			t.Errorf("private opt-in=%v: %v", allow, requestErr)
		}
	}
	// The public connection entry point still uses normal certificate trust:
	// permitting a private address must never accept this self-signed certificate.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	connected, err := ConnectHTTP(ctx, HTTPConfig{Endpoint: server.URL, AllowPrivateUpstream: true, Timeout: time.Second}, Options{})
	if connected != nil {
		_ = connected.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("private opt-in bypassed certificate validation: %v", err)
	}
}

func TestOriginScopedAuth_CanonicalOriginAndNoMutation(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"https://EXAMPLE.com/mcp", "https://example.com:443/mcp"} {
		capture := &captureRoundTripper{}
		transport := &originScopedAuthTransport{base: capture, targetOrigin: "https://example.com", bearerToken: "configured-token"}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer caller-token")
		response, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if capture.authorization != "Bearer configured-token" {
			t.Errorf("equivalent origin %s received %q", raw, capture.authorization)
		}
		if req.Header.Get("Authorization") != "Bearer caller-token" {
			t.Fatal("caller request mutated")
		}
	}
}

func TestConnectHTTP_RejectsPrivateHTTPSBeforeConnection(t *testing.T) {
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	client, err := ConnectHTTP(ctx, HTTPConfig{Endpoint: server.URL, Timeout: time.Second}, Options{})
	if client != nil {
		_ = client.Close()
	}
	if err == nil {
		t.Fatal("private HTTPS upstream accepted")
	}
	if got := connections.Load(); got != 0 {
		t.Fatalf("private address reached the server before rejection: %d connections", got)
	}
}
