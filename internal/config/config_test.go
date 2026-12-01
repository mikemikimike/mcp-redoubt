package config_test

import (
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/config"
)

func TestParse_AppliesSecureDefaultsAndRejectsInvalidRules(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte(`
rules:
  - name: allow-echo
    tools: ["echo"]
    effect: allow
`))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if cfg.PinMode != "enforce" {
		t.Fatalf("PinMode = %q, want enforce", cfg.PinMode)
	}
	if cfg.HTTP.ListenAddr != "127.0.0.1:8080" {
		t.Fatalf("ListenAddr = %q, want 127.0.0.1:8080", cfg.HTTP.ListenAddr)
	}
	if cfg.MaxTools != 20 {
		t.Fatalf("MaxTools = %d, want 20", cfg.MaxTools)
	}

	_, err = config.Parse([]byte(`
pin_mode: magic
`))
	if err == nil {
		t.Fatal("expected error for invalid pin_mode, got nil")
	}
}

func TestParse_PrivateUpstreamRequiresExplicitOptIn(t *testing.T) {
	t.Parallel()
	if config.DefaultConfig().Upstream.AllowPrivateUpstream {
		t.Fatal("private upstreams enabled by default")
	}
	cfg, err := config.Parse([]byte("upstream:\n  url: https://internal.example/mcp\n  allow_private_upstream: true\n"))
	if err != nil || !cfg.Upstream.AllowPrivateUpstream {
		t.Fatalf("explicit private upstream flag not loaded: %v", err)
	}
}
