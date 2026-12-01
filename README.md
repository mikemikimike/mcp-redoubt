# mcp-redoubt

Single-binary, CGO-free runtime guard, schema-pinning verifier, and idempotency breaker for the Model Context Protocol (MCP) written in Go.

`mcp-redoubt` sits between MCP clients (such as Claude Code, Cursor, or custom agent runtimes) and downstream `stdio` or `Streamable HTTP` MCP servers to enforce deterministic runtime boundaries without placing an LLM in the critical path.

## Architecture

```mermaid
flowchart LR
    C["MCP Client (stdio / Streamable HTTP)"] --> T["Transport Edge (Origin / Bearer / Payload Cap)"]
    T -->|"CallEnvelope"| G["guard.Engine (Fail-Closed)"]
    subgraph G["Deterministic Runtime Core"]
        direction TB
        P["1. PinVerifier (RFC 8785 JCS + SHA-256)"] --> S["2. Metadata Scanner (Unicode / Injection / Budget)"]
        S --> E["3. Policy Evaluator (YAML + bounded CEL)"]
        E --> I["4. Idempotency & Rate Limiter (bbolt)"]
        I --> R["5. Secret Redactor & JSONL Audit"]
    end
    G --> U["Upstream Client (exec.CommandContext / Origin-scoped HTTP)"]
```

All transport adapters normalize requests into `internal/envelope` before passing through `internal/guard`, keeping policy, pinning, and idempotency logic decoupled from protocol wire details. See [docs/adr/](docs/adr/) for design rationale.

## Core Controls

| Threat Vector | Control in `mcp-redoubt` |
| :--- | :--- |
| **Delayed Rug Pulls (`notifications/tools/list_changed`)** | Canonicalizes `(name, description, inputSchema, hints)` per **RFC 8785 (JCS)** and pins SHA-256 digests in `bbolt`. Unpinned or mutated tools fail closed in `enforce` mode. |
| **Tool Poisoning & Catalog Bloat** | Scans `tools/list` descriptions and schemas for invisible/bidirectional Unicode characters, directive injection patterns, and `max_tools` budget overflows. |
| **Retry Storms & Agent Loops** | Tracks `SHA256(session_id \|\| tool_name \|\| jcs(args))` in `bbolt` over a configurable TTL (`block` or `replay` mode) plus per-session token-bucket rate limiting. |
| **Scope Creep & Unsafe Mutations** | Evaluates YAML rules with bounded **CEL** (`cel.dev/cel-go`, `CostLimit(10000)`). Any unmatched tool is denied by default. |
| **Credential Leakage & Token Passthrough** | Scrubs configured environment secrets and common token patterns (`Bearer`, `sk-`, `ghp_`, `AKIA`) before writing audit JSONL or returning tool responses. Never forwards caller tokens upstream. |
| **DNS Rebinding & Shell Injection** | Binds `127.0.0.1` by default, enforces an `Origin` allowlist + constant-time Bearer checks, and launches `stdio` subprocesses directly via `exec.CommandContext` (shell wrappers rejected). |

Tool results preserve MCP text, image, audio, embedded-resource and resource-link
content, annotations, and structured results, including cached replays. Redaction
scrubs textual metadata, nested structured strings, tool descriptions and schemas,
and client-facing errors; image, audio and resource-blob bytes are passed through
without decoding or rewriting their binary contents. Schema pinning and policy
checks continue to use the original upstream definitions.

## Quickstart

Build the static binary (`CGO_ENABLED=0`):

```bash
CGO_ENABLED=0 go build -trimpath -o bin/mcp-redoubt ./cmd/mcp-redoubt
```

1. Validate a configuration file:

```bash
mcp-redoubt doctor --config examples/redoubt.yaml
```

2. Inspect and pin an upstream server's tools before allowing execution:

```bash
mcp-redoubt pin --config examples/redoubt.yaml --approve -- npx -y @modelcontextprotocol/server-filesystem ./workspace
```

3. Wrap a `stdio` MCP server (all proxy diagnostics go strictly to `stderr` so `stdout` stays clean for JSON-RPC):

```bash
mcp-redoubt wrap --config examples/redoubt.yaml -- npx -y @modelcontextprotocol/server-filesystem ./workspace
```

4. Serve over hardened `Streamable HTTP`:

```bash
REDOUBT_BEARER_TOKEN="change-me" mcp-redoubt serve --config examples/redoubt.yaml
```

## Verification & Benchmarks

Run unit, integration, and native fuzz checks:

```bash
CGO_ENABLED=0 go test -count=1 ./...
go vet ./...
go test -fuzz=FuzzCanonicalize -fuzztime=10s ./internal/pin
go test -fuzz=FuzzScanTool -fuzztime=10s ./internal/scanner
```

Measured in-memory guard overhead (`Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz`, `go test -bench=BenchmarkGuardEngine -benchmem ./internal/guard`):

- `BenchmarkGuardEngine_AllowReadCall-8`: **12,372 ns/op** (~12.4 µs), 3,992 B/op, 119 allocs/op.

## Known Limitations

- **Static metadata scanning is heuristic:** `internal/scanner` catches invisible Unicode smuggling and known directive patterns, not arbitrary semantic prompt injection phrased in benign prose. Use `pin_mode: enforce` alongside least-privilege CEL rules as the primary boundary.
- **Single-upstream per proxy instance:** v0.1 proxies one configured upstream server per `mcp-redoubt` process; multi-server federation with namespacing is planned for a future release.
- **No interactive Human-in-the-Loop (HitL) approval prompt yet:** denied `destructive` tools return a structured block error rather than pausing for terminal/webhook confirmation.
- **No full OAuth 2.1 Authorization Server:** `Streamable HTTP` mode enforces static Bearer tokens, `Origin` allowlists, and RFC/SDK localhost protection; dynamic OAuth token introspection is outside v0.1 scope.

## Project Documentation & License

- [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Apache License 2.0](LICENSE)

