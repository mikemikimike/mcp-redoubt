package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPConfig configures a remote Streamable HTTP upstream MCP connection.
type HTTPConfig struct {
	Endpoint    string
	BearerToken string
	Timeout     time.Duration
	// AllowPrivateUpstream opts HTTPS into loopback, private and CGNAT networks.
	AllowPrivateUpstream bool
}

// ValidateEndpointURL ensures upstream URLs use HTTPS (or loopback HTTP), have a host, and carry no embedded credentials.
func ValidateEndpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid upstream url: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("upstream url must include host")
	}
	if u.Hostname() == "" {
		return nil, errors.New("upstream url must include a hostname")
	}
	if u.User != nil {
		return nil, errors.New("upstream url must not contain embedded userinfo")
	}
	host := u.Hostname()
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil && (ip.Is4In6() || ip.Zone() != "") {
		return nil, errors.New("mapped or scoped upstream IP addresses are not permitted")
	}
	isLoopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback {
			return nil, fmt.Errorf("refusing plaintext http upstream %q outside loopback", raw)
		}
	default:
		return nil, fmt.Errorf("unsupported upstream url scheme %q", u.Scheme)
	}
	return u, nil
}

// ConnectHTTP connects to a remote Streamable HTTP MCP server without forwarding caller credentials.
func ConnectHTTP(ctx context.Context, cfg HTTPConfig, opts Options) (*SDKClient, error) {
	parsed, err := ValidateEndpointURL(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	httpClient, transport := newUpstreamHTTPClient(parsed, cfg)
	client, err := ConnectTransport(ctx, &mcp.StreamableClientTransport{
		Endpoint:   parsed.String(),
		HTTPClient: httpClient,
	}, opts)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	client.closeIdleConnections = transport.CloseIdleConnections
	return client, nil
}

func newUpstreamHTTPClient(parsed *url.URL, cfg HTTPConfig) (*http.Client, *http.Transport) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	policy := upstreamAddressPolicy{loopbackHTTP: parsed.Scheme == "http", allowPrivate: cfg.AllowPrivateUpstream}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: policy.control}
	// Use a dedicated direct transport: ambient proxies or a custom default
	// transport could otherwise dial on our behalf and bypass the peer policy.
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	targetOrigin := endpointOrigin(parsed)
	httpClient := &http.Client{
		Timeout: timeout,
		Transport: &originScopedAuthTransport{
			base:         transport,
			targetOrigin: targetOrigin,
			bearerToken:  cfg.BearerToken,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if _, err := ValidateEndpointURL(req.URL.String()); err != nil {
				return err
			}
			if endpointOrigin(req.URL) != targetOrigin {
				return errors.New("cross-origin redirect blocked by mcp-redoubt upstream policy")
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}

	return httpClient, transport
}

func endpointOrigin(u *url.URL) string {
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host
}

type originScopedAuthTransport struct {
	base         http.RoundTripper
	targetOrigin string
	bearerToken  string
}

func (t *originScopedAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	reqOrigin := endpointOrigin(clone.URL)
	clone.Header.Del("Proxy-Authorization")
	if t.bearerToken != "" && reqOrigin == t.targetOrigin {
		clone.Header.Set("Authorization", "Bearer "+t.bearerToken)
	} else {
		clone.Header.Del("Authorization")
	}
	return t.base.RoundTrip(clone)
}
