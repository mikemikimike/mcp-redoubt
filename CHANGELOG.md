# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **Atomic pinning & catalog epochs** (#32, #12): Added atomic `PutPinIfAbsent` in `MemoryStore` and `BoltStore`, `catalogEpoch` invalidation checks in `guard.Engine`, `atomic.Pointer` startup callback wiring, and rejection of empty/duplicate tool names.
- **HTTP upstream SSRF & TOCTOU defense** (#34, #10): Added socket-time `net.Dialer.Control` peer validation against private/loopback/CGNAT/metadata/reserved IP ranges, `upstream.allow_private_upstream` opt-in, normalized origin scoping for redirects/Bearer auth, and idle connection cleanup.
- **CLI & runtime version sharing** (#37, #2): Changed `app.Version` from `const` to `var` for `-ldflags -X` injection and shared the version across CLI, proxy server, and upstream client via `internal/buildinfo`.
- **Audit CLI resilience & config fallback** (#36, #7): `mcp-redoubt audit` warns on skipped malformed JSONL lines (and fails with `--strict`), honors `--config` → `audit_log_path` when `--file` is omitted, and defaults `--file` to `.redoubt/audit.jsonl`.
- **OS-independent policy tool globs** (#38, #3): Replaced `filepath.Match` with `path.Match` in `internal/policy` and validated tool glob patterns fail-closed at startup in `Config.Validate` and `policy.NewEvaluator`.
- **Config & policy hardening** (#35, #17): Rejected `max_tools <= 0` at startup, prevented policy rule `risk` values from downgrading inferred tool risk (`maxRisk`), and denied non-object JSON arguments (including `null`).

## [0.1.0] - 2026-11-30

### Added
- Hexagonal `internal/envelope` contract decoupling MCP transport adapters from the deterministic guard core.
- `internal/store` with `MemoryStore` and CGO-free `bbolt` (`0600`) storage for tool pins and TTL idempotency records.
- `internal/pin` implementing RFC 8785 JSON Canonicalization Scheme (JCS) + SHA-256 tool digest pinning (`enforce`, `tofu`, `audit`) and `FuzzCanonicalize`.
- `internal/scanner` detecting hidden/bidirectional Unicode runes, directive injection patterns in descriptions/schemas, and `max_tools` budget overflows, plus `FuzzScanTool`.
- `internal/policy` compiling YAML rules and bounded CEL (`cel.dev/cel-go`, `CostLimit(10000)`) expressions with fail-closed default deny.
- `internal/idempotency` providing per-session token-bucket rate limiting and TTL duplicate suppression (`block` and `replay` modes).
- `internal/redact` and `internal/audit` for credential scrubbing before emitting structured JSONL logs or returning tool outputs.
- `internal/transport` and `internal/upstream` supporting `stdio` (`exec.CommandContext` without shell wrappers) and hardened `Streamable HTTP` (`Origin` allowlist, constant-time Bearer auth, loopback default bind, origin-scoped upstream client).
- `internal/app` and `cmd/mcp-redoubt` CLI (`wrap`, `serve`, `pin`, `doctor`, `audit`, `version`), minimal Go MCP test harness (`internal/testutil/testmcp`), ADRs, `.goreleaser.yaml`, `Dockerfile`, and GitHub Actions CI.
