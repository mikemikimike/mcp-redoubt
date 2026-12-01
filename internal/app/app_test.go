package app_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/app"
	"github.com/Oscarbol09/mcp-redoubt/internal/audit"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

func TestRun_VersionDoctorAndAuditCLI(t *testing.T) {
	t.Parallel()

	var errBuf bytes.Buffer
	if err := app.Run(context.Background(), []string{"version"}, &errBuf); err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), "mcp-redoubt") {
		t.Fatalf("unexpected version output: %q", errBuf.String())
	}

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "redoubt.yaml")
	cfgContent := `
pin_mode: enforce
max_tools: 15
upstream:
  command: my-mcp-bin
  allowed_binaries: ["my-mcp-bin"]
rules:
  - name: allow-read
    tools: ["read_*"]
    risk: read
    effect: allow
`
	if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	errBuf.Reset()
	if err := app.Run(context.Background(), []string{"doctor", "--config", cfgFile}, &errBuf); err != nil {
		t.Fatalf("doctor command failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), "doctor ok") {
		t.Fatalf("unexpected doctor output: %q", errBuf.String())
	}

	auditFile := filepath.Join(dir, "audit.jsonl")
	sink := audit.NewJSONLSink(mustCreateFile(t, auditFile), nil)
	_ = sink.Record(audit.Event{Timestamp: time.Now().UTC(), Method: "tools/call", ToolName: "echo", Decision: audit.DecisionAllow})
	_ = sink.Record(audit.Event{Timestamp: time.Now().UTC(), Method: "tools/call", ToolName: "delete_note", Decision: audit.DecisionDeny, Reason: "blocked"})

	errBuf.Reset()
	if err := app.Run(context.Background(), []string{"audit", "--file", auditFile, "--denied-only"}, &errBuf); err != nil {
		t.Fatalf("audit command failed: %v", err)
	}
	out := errBuf.String()
	if strings.Contains(out, "echo") || !strings.Contains(out, "delete_note") {
		t.Fatalf("expected only denied event in audit output, got: %q", out)
	}
}

func TestDoctor_RejectsUnsafeInjectedEnvironment(t *testing.T) {
	t.Parallel()
	configPath := filepath.Join(t.TempDir(), "redoubt.yaml")
	config := "upstream:\n  command: my-mcp-bin\n  inject_env:\n    NODE_OPTIONS: synthetic-secret-value\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := app.Run(t.Context(), []string{"doctor", "--config", configPath}, &output)
	if !errors.Is(err, envelope.ErrInvalidCommand) {
		t.Fatalf("doctor accepted unsafe environment: %v", err)
	}
	if strings.Contains(err.Error(), "synthetic-secret-value") || strings.Contains(output.String(), "synthetic-secret-value") {
		t.Fatal("doctor exposed an injected value")
	}
}

func mustCreateFile(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open %q: %v", path, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}
