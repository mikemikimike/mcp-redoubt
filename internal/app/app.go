package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/audit"
	"github.com/Oscarbol09/mcp-redoubt/internal/buildinfo"
	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/guard"
	"github.com/Oscarbol09/mcp-redoubt/internal/idempotency"
	"github.com/Oscarbol09/mcp-redoubt/internal/pin"
	"github.com/Oscarbol09/mcp-redoubt/internal/policy"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
	"github.com/Oscarbol09/mcp-redoubt/internal/scanner"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
	"github.com/Oscarbol09/mcp-redoubt/internal/transport"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
)

// Version is the release version. Declared as a var (not const) so GoReleaser
// and `go build -ldflags "-X .../internal/app.Version=..."` can inject it.
// init mirrors the (possibly linker-injected) value into buildinfo so proxy and
// upstream MCP Implementations share one runtime version.
var Version = "0.1.0"

func init() {
	buildinfo.Version = Version
}

// Run dispatches the mcp-redoubt CLI subcommands with all diagnostics written to stderr.
func Run(ctx context.Context, args []string, stderr io.Writer) error {
	if stderr == nil {
		stderr = os.Stderr
	}
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand")
	}

	switch args[0] {
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stderr, "mcp-redoubt %s\n", Version)
		return nil
	case "help", "--help", "-h":
		printUsage(stderr)
		return nil
	case "wrap":
		return runWrap(ctx, args[1:], stderr)
	case "serve":
		return runServe(ctx, args[1:], stderr)
	case "pin":
		return runPin(ctx, args[1:], stderr)
	case "doctor":
		return runDoctor(args[1:], stderr)
	case "audit":
		return runAudit(args[1:], stderr)
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "mcp-redoubt: fail-closed runtime guard and audit proxy for MCP")
	_, _ = fmt.Fprintln(w, "usage:")
	_, _ = fmt.Fprintln(w, "  mcp-redoubt wrap   [--config redoubt.yaml] [--pin-mode enforce|tofu|audit] -- <cmd> [args...]")
	_, _ = fmt.Fprintln(w, "  mcp-redoubt serve  --config redoubt.yaml")
	_, _ = fmt.Fprintln(w, "  mcp-redoubt pin    [--config redoubt.yaml] [--approve] [-- <cmd> [args...]]")
	_, _ = fmt.Fprintln(w, "  mcp-redoubt doctor --config redoubt.yaml")
	_, _ = fmt.Fprintln(w, "  mcp-redoubt audit  [--config redoubt.yaml] [--file audit.jsonl] [--denied-only] [--strict]")
	_, _ = fmt.Fprintln(w, "  mcp-redoubt version")
}

func runWrap(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to YAML policy configuration")
	pinMode := fs.String("pin-mode", "", "override pin_mode (enforce|tofu|audit)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return errors.New("wrap requires a downstream command after '--'")
	}

	cfg, err := loadOrDefaultConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *pinMode != "" {
		cfg.PinMode = *pinMode
	}
	cfg.Upstream.Command = cmdArgs[0]
	cfg.Upstream.Args = cmdArgs[1:]
	if verr := cfg.Validate(); verr != nil {
		return verr
	}

	rt, cleanup, err := buildRuntime(ctx, cfg, stderr)
	if err != nil {
		return err
	}
	defer cleanup()

	proxy := transport.NewProxyServer(rt.engine, transport.Options{
		Logger:          rt.logger,
		TransportType:   envelope.TransportStdio,
		MaxPayloadBytes: cfg.MaxPayloadBytes,
	})
	return proxy.RunStdio(ctx)
}

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "redoubt.yaml", "path to YAML policy configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}

	var bearer string
	if cfg.HTTP.BearerTokenEnv != "" {
		bearer = strings.TrimSpace(os.Getenv(cfg.HTTP.BearerTokenEnv))
	}
	httpOpts := transport.HTTPOptions{
		ListenAddr:      cfg.HTTP.ListenAddr,
		AllowRemote:     cfg.HTTP.AllowRemote,
		AllowedOrigins:  cfg.HTTP.AllowedOrigins,
		BearerToken:     bearer,
		MaxRequestBytes: cfg.HTTP.MaxRequestBytes,
		SessionTimeout:  cfg.HTTP.SessionTimeout,
	}
	if verr := transport.ValidateHTTPOptions(httpOpts); verr != nil {
		return verr
	}

	rt, cleanup, err := buildRuntime(ctx, cfg, stderr)
	if err != nil {
		return err
	}
	defer cleanup()
	httpOpts.Logger = rt.logger

	proxy := transport.NewProxyServer(rt.engine, transport.Options{
		Logger:          rt.logger,
		TransportType:   envelope.TransportStreamableHTTP,
		MaxPayloadBytes: cfg.MaxPayloadBytes,
	})

	srv, err := transport.NewHTTPServer(proxy, httpOpts)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		rt.logger.Info("listening Streamable HTTP", "addr", srv.Addr)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case serveErr := <-errCh:
		return serveErr
	}
}

func runPin(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to YAML policy configuration")
	approve := fs.Bool("approve", false, "persist inspected tool hashes as the trusted baseline")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadOrDefaultConfig(*cfgPath)
	if err != nil {
		return err
	}
	if rest := fs.Args(); len(rest) > 0 {
		cfg.Upstream.Command = rest[0]
		cfg.Upstream.Args = rest[1:]
	}

	st, err := openStore(cfg.StorePath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	up, err := connectUpstream(ctx, cfg, nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()

	tools, err := up.ListTools(ctx)
	if err != nil {
		return err
	}
	findings := scanner.ScanCatalog(tools, cfg.MaxTools)
	for _, f := range findings {
		_, _ = fmt.Fprintf(stderr, "[%s] %s (%s): %s\n", strings.ToUpper(string(f.Severity)), f.ToolName, f.RuleID, f.Message)
	}
	if scanner.HasBlocking(findings) {
		return fmt.Errorf("%w: refusing to pin catalog with high-severity scan findings", envelope.ErrToolBlocked)
	}

	for _, t := range tools {
		h, herr := pin.HashTool(t)
		if herr != nil {
			return herr
		}
		_, _ = fmt.Fprintf(stderr, "tool=%s digest=%s\n", t.Name, h)
	}

	if *approve {
		verifier := pin.NewVerifier(st, pin.ModeEnforce)
		if err := verifier.PinAll(tools); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stderr, "pinned %d tool(s) in %s\n", len(tools), cfg.StorePath)
	}
	return nil
}

func runDoctor(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "redoubt.yaml", "path to YAML policy configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := policy.NewEvaluator(cfg.Rules); err != nil {
		return fmt.Errorf("policy check failed: %w", err)
	}
	if cfg.Upstream.URL != "" {
		if _, err := upstream.ValidateEndpointURL(cfg.Upstream.URL); err != nil {
			return err
		}
	} else if cfg.Upstream.Command != "" {
		if err := upstream.ValidateCommand(upstream.CommandSpec{
			Binary:          cfg.Upstream.Command,
			Args:            cfg.Upstream.Args,
			Env:             cfg.Upstream.InjectEnv,
			AllowedBinaries: cfg.Upstream.AllowedBinaries,
		}); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(stderr, "doctor ok: config=%s pin_mode=%s rules=%d max_tools=%d\n", *cfgPath, cfg.PinMode, len(cfg.Rules), cfg.MaxTools)
	return nil
}

func runAudit(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	const defaultAuditFile = ".redoubt/audit.jsonl"
	filePath := fs.String("file", defaultAuditFile, "path to audit JSONL file")
	cfgPath := fs.String("config", "", "path to YAML config; uses audit_log_path when --file is omitted")
	deniedOnly := fs.Bool("denied-only", false, "only display denied events")
	strict := fs.Bool("strict", false, "fail if any malformed JSONL lines are skipped")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fileExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "file" {
			fileExplicit = true
		}
	})

	resolvedPath := *filePath
	if !fileExplicit && *cfgPath != "" {
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
		if cfg.AuditLogPath != "" {
			resolvedPath = cfg.AuditLogPath
		}
	}

	// #nosec G304 -- audit log path is explicitly provided by the operator via --file or the operator's config file.
	f, err := os.Open(resolvedPath)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", resolvedPath, err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	skipped := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			skipped++
			continue
		}
		if *deniedOnly && ev.Decision != audit.DecisionDeny {
			continue
		}
		_, _ = fmt.Fprintf(stderr, "%s decision=%s method=%s tool=%s reason=%s\n",
			ev.Timestamp.Format(time.RFC3339), ev.Decision, ev.Method, ev.ToolName, ev.Reason)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if skipped > 0 {
		_, _ = fmt.Fprintf(stderr, "warning: skipped %d malformed JSONL line(s) in %q\n", skipped, resolvedPath)
		if *strict {
			return fmt.Errorf("audit: %d malformed JSONL line(s) in %q (--strict)", skipped, resolvedPath)
		}
	}
	return nil
}

type runtimeHandles struct {
	engine *guard.Engine
	logger *slog.Logger
}

func buildRuntime(ctx context.Context, cfg config.Config, stderr io.Writer) (*runtimeHandles, func(), error) {
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := openStore(cfg.StorePath)
	if err != nil {
		return nil, nil, err
	}

	eval, err := policy.NewEvaluator(cfg.Rules)
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}

	var redactTargets []string
	redactTargets = append(redactTargets, cfg.RedactEnvVars...)
	if cfg.HTTP.BearerTokenEnv != "" {
		redactTargets = append(redactTargets, cfg.HTTP.BearerTokenEnv)
	}
	if cfg.Upstream.BearerTokenEnv != "" {
		redactTargets = append(redactTargets, cfg.Upstream.BearerTokenEnv)
	}
	redactor := redact.FromEnvVars(redactTargets)

	auditSink := audit.Sink(audit.NewJSONLSink(stderr, redactor.String))
	var auditFile *os.File
	if cfg.AuditLogPath != "" {
		if mkErr := os.MkdirAll(filepath.Dir(cfg.AuditLogPath), 0o700); mkErr != nil {
			_ = st.Close()
			return nil, nil, fmt.Errorf("create audit log dir: %w", mkErr)
		}
		auditFile, err = os.OpenFile(cfg.AuditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			_ = st.Close()
			return nil, nil, fmt.Errorf("open audit log %q: %w", cfg.AuditLogPath, err)
		}
		auditSink = audit.NewJSONLSink(auditFile, redactor.String)
	}

	var engineTarget atomic.Pointer[guard.Engine]
	up, err := connectUpstream(ctx, cfg, logger, func() {
		if engine := engineTarget.Load(); engine != nil {
			engine.InvalidateCatalog()
		}
	})
	if err != nil {
		if auditFile != nil {
			_ = auditFile.Close()
		}
		_ = st.Close()
		return nil, nil, err
	}

	verifier := pin.NewVerifier(st, pin.Mode(cfg.PinMode))
	breaker := idempotency.NewBreaker(st, idempotency.Options{
		TTL:               cfg.Idempotency.TTL,
		Mode:              idempotency.Mode(cfg.Idempotency.Mode),
		RequestsPerMinute: cfg.Idempotency.RequestsPerMinute,
		Burst:             cfg.Idempotency.Burst,
	})
	engine := guard.NewEngine(up, verifier, eval, breaker, redactor, auditSink, guard.Options{
		MaxTools:           cfg.MaxTools,
		IdempotencyApplyTo: cfg.Idempotency.ApplyTo,
	})
	engineTarget.Store(engine)

	cleanup := func() {
		_ = up.Close()
		if auditFile != nil {
			_ = auditFile.Close()
		}
		_ = st.Close()
	}
	return &runtimeHandles{engine: engine, logger: logger}, cleanup, nil
}

func connectUpstream(ctx context.Context, cfg config.Config, logger *slog.Logger, onChanged func()) (upstream.Client, error) {
	opts := upstream.Options{Logger: logger, OnToolsChanged: onChanged}
	if cfg.Upstream.URL != "" {
		var token string
		if cfg.Upstream.BearerTokenEnv != "" {
			token = strings.TrimSpace(os.Getenv(cfg.Upstream.BearerTokenEnv))
		}
		return upstream.ConnectHTTP(ctx, upstream.HTTPConfig{
			AllowPrivateUpstream: cfg.Upstream.AllowPrivateUpstream,
			Endpoint:             cfg.Upstream.URL,
			BearerToken:          token,
		}, opts)
	}
	return upstream.ConnectCommand(ctx, upstream.CommandSpec{
		Binary:          cfg.Upstream.Command,
		Args:            cfg.Upstream.Args,
		Env:             cfg.Upstream.InjectEnv,
		AllowedBinaries: cfg.Upstream.AllowedBinaries,
	}, opts)
}

func openStore(path string) (store.Store, error) {
	if path == "" || path == ":memory:" {
		return store.NewMemoryStore(), nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	return store.OpenBoltStore(path)
}

func loadOrDefaultConfig(path string) (config.Config, error) {
	if path == "" {
		return config.DefaultConfig(), nil
	}
	return config.LoadFile(path)
}
