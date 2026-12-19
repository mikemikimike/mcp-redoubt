# ADR 0006: Check HTTP Upstream Addresses at Socket Connect

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Requiring HTTPS does not prevent a remote MCP hostname from resolving to local
services or cloud metadata. A DNS preflight followed by an independent dial can
also be bypassed by changing DNS answers between those operations.

## Decision

Use a dedicated direct HTTP transport with a `net.Dialer.Control` callback. Check
the numeric destination after resolution, before each socket connects, including
fallback addresses and reconnects. Preserve TLS certificate verification and
hostname validation. Ambient HTTP proxies and changes to `http.DefaultTransport`
do not affect this connection: a proxy could resolve and connect on our behalf.

HTTPS defaults to public unicast addresses. Reject loopback, RFC 1918/IPv6 private
networks, CGNAT, link-local/metadata, multicast, unspecified, mapped/scoped IPv6
and special-use/reserved ranges. IPv6 is limited to allocated global unicast
`2000::/3`, excluding protocol-assignment, documentation and 6to4 ranges.

For an intentionally trusted internal HTTPS deployment, set:

```yaml
upstream:
  url: https://internal.example/mcp
  allow_private_upstream: true
```

This opt-in permits loopback, private networks and CGNAT. It does not permit
link-local/metadata, multicast or other reserved destinations. Explicit loopback
HTTP endpoints retain compatibility, but their actual socket addresses must also
be loopback; this exception never enables plaintext access to private/public
remote addresses. IPv4-mapped and zone-scoped URL literals are rejected.

Canonicalize origin scheme/host casing and default ports for both redirect and
authentication policy. Redirects must remain on that origin and stop after five
hops. Strip caller Authorization and Proxy-Authorization, then apply only the
configured upstream bearer to the target origin. Close the dedicated transport's
idle connections after failed initialization and when the SDK client closes.

## Consequences

Private HTTPS servers require explicit operator approval and valid TLS trust.
Proxy-only deployments require a separately designed, equivalent peer policy;
environment proxy settings are intentionally ignored. Address classification is
conservative for special-use ranges and should be reviewed when allocations
change. A public server's own access to private networks remains its operator's
responsibility. HTTP redirects cannot broaden the configured trust origin.
