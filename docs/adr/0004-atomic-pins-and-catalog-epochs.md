# ADR 0004: Atomic First-Use Pins and Catalog Epochs

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Concurrent first observations must agree on one pin even across separate
verifiers. A tools-list response can also become obsolete while it is in flight
if a list-changed notification invalidates the cached catalog.

## Decision

Choose the first pin inside one store operation: a MemoryStore lock or a bbolt
write transaction. Return the winning digest without replacing it. Explicit
pin approval remains an unconditional update.

Capture a catalog epoch before fetching tools. Under the guard's catalog lock,
check that epoch, verify/pin the definitions and publish the cache. An obsolete
response fails closed with a retryable schema-drift error before creating pins.
Upstream network IO stays outside this lock. Startup callbacks load their guard
through an atomic pointer, published only after construction completes.

Validate all routing names before scanning/pinning a catalog: empty and duplicate
names are invalid even in audit mode.

## Consequences

Store transactions arbitrate competing schemas without process-local verifier
locks. Catalog invalidation is ordered with pinning and publication, at the cost
of holding the catalog lock during pin-store IO. Clients may retry a list request
superseded by a notification; it cannot repopulate the invalidated cache.
