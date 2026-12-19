package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	versionOut := errBuf.String()
	if !strings.Contains(versionOut, "mcp-redoubt") || !strings.Contains(versionOut, app.Version) {
		t.Fatalf("unexpected version output: %q (want app.Version=%q)", versionOut, app.Version)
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

func TestDoctor_AllowsConfiguredBinaryUnavailableLocally(t *testing.T) {
	t.Parallel()
	missingBinary := filepath.Join(t.TempDir(), "not-installed-mcp-server")
	configPath := filepath.Join(t.TempDir(), "redoubt.yaml")
	config := "upstream:\n  command: " + missingBinary + "\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := app.Run(t.Context(), []string{"doctor", "--config", configPath}, &output); err != nil {
		t.Fatalf("doctor rejected an unavailable configured binary: %v", err)
	}
	if !strings.Contains(output.String(), "doctor ok") {
		t.Fatalf("unexpected doctor output: %q", output.String())
	}
}

func TestRun_AuditWarnsOnMalformedJSONL(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	auditFile := filepath.Join(dir, "audit.jsonl")
	content := "" +
		`{"ts":"2026-01-01T00:00:00Z","trace_id":"","session_id":"","transport":"stdio","method":"tools/call","tool_name":"echo","decision":"allow","latency_ms":0}` + "\n" +
		"not-json\n" +
		`{"ts":"2026-01-01T00:00:01Z","trace_id":"","session_id":"","transport":"stdio","method":"tools/call","tool_name":"delete_note","decision":"deny","reason":"blocked","latency_ms":0}` + "\n"
	if err := os.WriteFile(auditFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write audit file: %v", err)
	}

	var errBuf bytes.Buffer
	if err := app.Run(context.Background(), []string{"audit", "--file", auditFile}, &errBuf); err != nil {
		t.Fatalf("audit command failed: %v", err)
	}
	out := errBuf.String()
	if !strings.Contains(out, "echo") || !strings.Contains(out, "delete_note") {
		t.Fatalf("expected valid events in output, got: %q", out)
	}
	if !strings.Contains(out, "warning: skipped 1 malformed JSONL line(s)") {
		t.Fatalf("expected malformed-line warning, got: %q", out)
	}
}

func TestRun_AuditStrictFailsOnMalformedJSONL(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	auditFile := filepath.Join(dir, "audit.jsonl")
	content := "" +
		`{"ts":"2026-01-01T00:00:00Z","trace_id":"","session_id":"","transport":"stdio","method":"tools/call","tool_name":"echo","decision":"allow","latency_ms":0}` + "\n" +
		"{broken\n"
	if err := os.WriteFile(auditFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write audit file: %v", err)
	}

	var errBuf bytes.Buffer
	err := app.Run(context.Background(), []string{"audit", "--file", auditFile, "--strict"}, &errBuf)
	if err == nil {
		t.Fatal("expected --strict audit to fail on malformed JSONL, got nil")
	}
	if !strings.Contains(err.Error(), "--strict") {
		t.Fatalf("expected --strict in error, got: %v", err)
	}
	if !strings.Contains(errBuf.String(), "warning: skipped 1 malformed JSONL line(s)") {
		t.Fatalf("expected warning before failure, got: %q", errBuf.String())
	}
}

func TestRun_AuditConfigUsesAuditLogPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	auditDir := filepath.Join(dir, ".redoubt")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	auditFile := filepath.Join(auditDir, "audit.jsonl")
	sink := audit.NewJSONLSink(mustCreateFile(t, auditFile), nil)
	_ = sink.Record(audit.Event{Timestamp: time.Now().UTC(), Method: "tools/call", ToolName: "from_config", Decision: audit.DecisionDeny, Reason: "blocked"})

	cfgFile := filepath.Join(dir, "redoubt.yaml")
	cfgContent := fmt.Sprintf(`
pin_mode: enforce
audit_log_path: %s
max_tools: 15
upstream:
  command: my-mcp-bin
  allowed_binaries: ["my-mcp-bin"]
rules:
  - name: allow-read
    tools: ["read_*"]
    risk: read
    effect: allow
`, filepath.ToSlash(auditFile))
	if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var errBuf bytes.Buffer
	if err := app.Run(context.Background(), []string{"audit", "--config", cfgFile}, &errBuf); err != nil {
		t.Fatalf("audit --config failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), "from_config") {
		t.Fatalf("expected event from config audit_log_path, got: %q", errBuf.String())
	}
}

func TestRun_AuditExplicitFileOverridesConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgAudit := filepath.Join(dir, "from-config.jsonl")
	explicitAudit := filepath.Join(dir, "explicit.jsonl")
	_ = audit.NewJSONLSink(mustCreateFile(t, cfgAudit), nil).Record(audit.Event{
		Timestamp: time.Now().UTC(), Method: "tools/call", ToolName: "config_only", Decision: audit.DecisionDeny, Reason: "blocked",
	})
	_ = audit.NewJSONLSink(mustCreateFile(t, explicitAudit), nil).Record(audit.Event{
		Timestamp: time.Now().UTC(), Method: "tools/call", ToolName: "explicit_only", Decision: audit.DecisionDeny, Reason: "blocked",
	})

	cfgFile := filepath.Join(dir, "redoubt.yaml")
	cfgContent := fmt.Sprintf(`
pin_mode: enforce
audit_log_path: %s
max_tools: 15
upstream:
  command: my-mcp-bin
  allowed_binaries: ["my-mcp-bin"]
rules:
  - name: allow-read
    tools: ["read_*"]
    risk: read
    effect: allow
`, filepath.ToSlash(cfgAudit))
	if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var errBuf bytes.Buffer
	if err := app.Run(context.Background(), []string{"audit", "--config", cfgFile, "--file", explicitAudit}, &errBuf); err != nil {
		t.Fatalf("audit command failed: %v", err)
	}
	out := errBuf.String()
	if strings.Contains(out, "config_only") || !strings.Contains(out, "explicit_only") {
		t.Fatalf("expected --file to win over --config, got: %q", out)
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
