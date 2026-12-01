# ADR 0005: Isolate Upstream Process Environments and Executable Paths

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

A stdio MCP server is a separate process. Inheriting the guard's entire
environment exposes HTTP bearer tokens, provider credentials and unrelated host
secrets. Comparing only executable basenames also discards the directory boundary
an operator expresses with a path-qualified allowlist entry.

## Decision

Pass only `PATH`, `HOME`, `USERPROFILE`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`,
`TEMP` and `TMP` by default. Windows additionally retains `SYSTEMROOT`, `WINDIR`,
`APPDATA` and `LOCALAPPDATA` for OS and package-launcher compatibility. Other
credentials must be supplied explicitly through `upstream.inject_env`.

Explicit entries replace inherited entries once, using the platform's environment
key identity. Reject malformed entries, ambiguous Windows key spellings and
loader/runtime hijack variables, including `LD_*`, `DYLD_*`, `NODE_OPTIONS`,
Python startup/import paths, shell startup variables and executable-search/system
path overrides. Validation is shared by `doctor` and process launch and never
prints environment values.

A basename allowlist retains its existing PATH-based behavior. An entry containing
a path separator instead requires the same resolved absolute executable path,
including symlink resolution and Windows case comparison. Execute that resolved
path directly; do not resolve the command again after the permission check.

## Operator Guidance and Consequences

Prefer an absolute path to a trusted executable for a strict allowlist. Protect
that file and its containing directories from untrusted writes. This check does
not make mutable executable files immutable.

Allowing `npx`, `node`, `python3` or another interpreter also permits the code and
packages supplied in its arguments. Review those arguments, package versions,
working-directory inputs and explicit credentials as part of the upstream trust
decision. An executable allowlist is not an OS sandbox or a script/package policy.

Existing servers that depended on ambient credentials now need explicit
`inject_env` entries. Direct subprocess launch, argument separation and shell
wrapper rejection remain in force; network-upstream authentication is unchanged.
