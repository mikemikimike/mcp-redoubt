package config_test

import (
	"strings"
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

func TestValidate_RejectsMalformedToolGlobs(t *testing.T) {
	t.Parallel()

	cfg := config.DefaultConfig()
	cfg.Rules = []config.RuleConfig{{
		Name:   "bad-glob",
		Tools:  []string{"delete_[*"},
		Effect: config.EffectDeny,
	}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() expected error for malformed tool glob, got nil")
	}
	if !strings.Contains(err.Error(), "invalid tool glob pattern") {
		t.Fatalf("Validate() error = %v, want invalid tool glob pattern", err)
	}

	cfg.Rules = []config.RuleConfig{{
		Name:   "ok-namespaced",
		Tools:  []string{"github/*", "fs*"},
		Effect: config.EffectAllow,
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error for valid namespaced globs: %v", err)
	}

	cfg.Rules = []config.RuleConfig{{
		Name:   "empty-pattern",
		Tools:  []string{""},
		Effect: config.EffectAllow,
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() expected error for empty tool pattern, got nil")
	}
}

func TestParse_RejectsNonPositiveMaxTools(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{"zero disables the catalog budget", "max_tools: 0\n", true},
		{"negative", "max_tools: -1\n", true},
		{"positive", "max_tools: 1\n", false},
		{"omitted uses default", "pin_mode: enforce\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := config.Parse([]byte(tc.yaml))
			if (err != nil) != tc.wantErr {
				t.Fatalf("Parse() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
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
