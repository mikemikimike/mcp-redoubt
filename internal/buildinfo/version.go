package buildinfo

// Version is the shared mcp-redoubt release identifier used by the CLI,
// proxy Implementation, and upstream client Implementation.
//
// Prefer injecting via -ldflags -X on app.Version (see app.init); that path
// is what .goreleaser.yaml targets. Direct -X on this symbol also works.
var Version = "0.1.0"
