package guard

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/audit"
	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/idempotency"
	"github.com/Oscarbol09/mcp-redoubt/internal/pin"
	"github.com/Oscarbol09/mcp-redoubt/internal/policy"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
	"github.com/Oscarbol09/mcp-redoubt/internal/scanner"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
)

// Options configures the core fail-closed Guard Engine.
type Options struct {
	MaxTools           int
	IdempotencyApplyTo string // mutations | all
}

// Engine enforces schema pinning, metadata scanning, policy evaluation, idempotency, and audit redaction.
type Engine struct {
	upstream upstream.Client
	verifier *pin.Verifier
	eval     *policy.Evaluator
	breaker  *idempotency.Breaker
	redactor *redact.Redactor
	audit    audit.Sink
	opts     Options

	mu           sync.RWMutex
	catalog      map[string]envelope.ToolDef
	catalogEpoch uint64
}

// NewEngine wires the deterministic security pipeline around an upstream MCP client.
func NewEngine(
	up upstream.Client,
	verifier *pin.Verifier,
	eval *policy.Evaluator,
	breaker *idempotency.Breaker,
	redactor *redact.Redactor,
	auditSink audit.Sink,
	opts Options,
) *Engine {
	if auditSink == nil {
		auditSink = audit.NopSink{}
	}
	if opts.IdempotencyApplyTo == "" {
		opts.IdempotencyApplyTo = "mutations"
	}
	return &Engine{
		upstream: up,
		verifier: verifier,
		eval:     eval,
		breaker:  breaker,
		redactor: redactor,
		audit:    auditSink,
		opts:     opts,
		catalog:  make(map[string]envelope.ToolDef),
	}
}

// InvalidateCatalog drops cached tool definitions (typically triggered by notifications/tools/list_changed).
func (e *Engine) InvalidateCatalog() {
	e.mu.Lock()
	e.catalogEpoch++
	e.catalog = make(map[string]envelope.ToolDef)
	e.mu.Unlock()
}

// ListTools retrieves upstream tools, scans for poisoning/budget violations, verifies pins, and caches clean defs.
func (e *Engine) ListTools(ctx context.Context, session envelope.SessionContext) (defs []envelope.ToolDef, err error) {
	defer func() { err = e.redactor.Error(err) }()
	start := time.Now()
	e.mu.RLock()
	epoch := e.catalogEpoch
	e.mu.RUnlock()
	tools, err := e.upstream.ListTools(ctx)
	if err != nil {
		e.record(audit.Event{
			SessionID: session.SessionID,
			Principal: session.Principal,
			Transport: string(session.Transport),
			Method:    "tools/list",
			Decision:  audit.DecisionDeny,
			Reason:    err.Error(),
			LatencyMs: time.Since(start).Milliseconds(),
		})
		return nil, err
	}

	findings := scanner.ScanCatalog(tools, e.opts.MaxTools)
	if scanner.HasBlocking(findings) {
		reason := fmt.Sprintf("metadata scanner blocked catalog: %s (%s)", findings[0].RuleID, findings[0].Message)
		e.record(audit.Event{
			SessionID: session.SessionID,
			Principal: session.Principal,
			Transport: string(session.Transport),
			Method:    "tools/list",
			ToolName:  findings[0].ToolName,
			Decision:  audit.DecisionDeny,
			Reason:    reason,
			LatencyMs: time.Since(start).Milliseconds(),
		})
		return nil, fmt.Errorf("%w: %s", envelope.ErrToolBlocked, reason)
	}

	// Sanitize the outward copy before taking the lock. Only the original
	// definitions are pinned and published to the internal catalog.
	denyRedaction := func(reason string) {
		e.record(audit.Event{
			SessionID: session.SessionID,
			Principal: session.Principal,
			Transport: string(session.Transport),
			Method:    "tools/list",
			Decision:  audit.DecisionDeny,
			Reason:    reason,
			LatencyMs: time.Since(start).Milliseconds(),
		})
	}
	defs = make([]envelope.ToolDef, len(tools))
	for i, tool := range tools {
		if e.redactor.String(tool.Name) != tool.Name {
			denyRedaction("tool name contains a secret")
			return nil, fmt.Errorf("%w: tool name contains a secret", envelope.ErrToolBlocked)
		}
		tool.Description = e.redactor.String(tool.Description)
		tool.InputSchema, err = e.redactor.JSON(tool.InputSchema)
		if err != nil {
			denyRedaction("failed to redact tool schema")
			return nil, fmt.Errorf("%w: redact tool schema: %v", envelope.ErrToolBlocked, err)
		}
		defs[i] = tool
	}

	// Upstream IO remains outside the lock. Pinning and publication share the
	// epoch check so a superseded response cannot seed pins or restore the cache.
	e.mu.Lock()
	var verifyErr error
	if epoch != e.catalogEpoch {
		verifyErr = fmt.Errorf("%w: catalog changed during tools/list; retry", envelope.ErrSchemaDrift)
	} else {
		_, verifyErr = e.verifier.VerifyCatalog(tools)
	}
	if verifyErr != nil {
		e.mu.Unlock()
		e.record(audit.Event{
			SessionID: session.SessionID,
			Principal: session.Principal,
			Transport: string(session.Transport),
			Method:    "tools/list",
			Decision:  audit.DecisionDeny,
			Reason:    verifyErr.Error(),
			LatencyMs: time.Since(start).Milliseconds(),
		})
		return nil, verifyErr
	}

	nextCatalog := make(map[string]envelope.ToolDef, len(tools))
	for _, tool := range tools {
		nextCatalog[tool.Name] = tool
	}
	e.catalog = nextCatalog
	e.mu.Unlock()
	e.record(audit.Event{
		SessionID: session.SessionID,
		Principal: session.Principal,
		Transport: string(session.Transport),
		Method:    "tools/list",
		Decision:  audit.DecisionAllow,
		Reason:    fmt.Sprintf("verified %d tool(s)", len(tools)),
		LatencyMs: time.Since(start).Milliseconds(),
	})
	return defs, nil
}

// CallTool enforces pin verification, fail-closed policy, rate limiting, idempotency, and response redaction.
func (e *Engine) CallTool(ctx context.Context, req envelope.CallRequest) (result *envelope.CallResult, err error) {
	defer func() { err = e.redactor.Error(err) }()
	start := time.Now()
	argsHash, err := pin.HashArgs(req.Arguments)
	if err != nil {
		e.recordCall(req, "", audit.DecisionDeny, fmt.Sprintf("canonicalize args: %v", err), start)
		return nil, fmt.Errorf("%w: invalid JSON arguments: %v", envelope.ErrToolBlocked, err)
	}

	def, ok := e.lookupTool(req.ToolName)
	if !ok {
		if _, listErr := e.ListTools(ctx, req.Session); listErr != nil {
			e.recordCall(req, argsHash, audit.DecisionDeny, listErr.Error(), start)
			return nil, listErr
		}
		def, ok = e.lookupTool(req.ToolName)
		if !ok {
			e.recordCall(req, argsHash, audit.DecisionDeny, "unknown tool not in verified catalog", start)
			return nil, fmt.Errorf("%w: unknown tool %q", envelope.ErrToolBlocked, req.ToolName)
		}
	}

	if verr := e.verifier.VerifyTool(def); verr != nil {
		e.recordCall(req, argsHash, audit.DecisionDeny, verr.Error(), start)
		return nil, verr
	}

	decision := e.eval.Evaluate(req, def)
	if !decision.Allowed {
		e.recordCall(req, argsHash, audit.DecisionDeny, decision.Reason, start)
		return nil, fmt.Errorf("%w: %s", envelope.ErrPolicyDenied, decision.Reason)
	}

	if e.breaker != nil {
		if rerr := e.breaker.AllowRate(req.Session.SessionID); rerr != nil {
			e.recordCall(req, argsHash, audit.DecisionDeny, rerr.Error(), start)
			return nil, rerr
		}
	}

	var lease *idempotency.Lease
	if e.breaker != nil && e.shouldDeduplicate(decision.Risk) {
		var replayed *envelope.CallResult
		lease, replayed, err = e.breaker.Acquire(req.Session.SessionID, req.ToolName, argsHash)
		if err != nil {
			e.recordCall(req, argsHash, audit.DecisionDeny, err.Error(), start)
			return nil, err
		}
		if replayed != nil {
			safe, redactErr := e.redactor.Result(replayed)
			if redactErr != nil {
				e.recordCall(req, argsHash, audit.DecisionDeny, "failed to redact cached result", start)
				return nil, fmt.Errorf("%w: redact cached result: %v", envelope.ErrUpstreamFailure, redactErr)
			}
			e.recordCall(req, argsHash, audit.DecisionReplay, "idempotent cached replay", start)
			return safe, nil
		}
	}

	res, err := e.upstream.CallTool(ctx, req.ToolName, req.Arguments)
	if err != nil {
		if lease != nil {
			_ = lease.Release()
		}
		e.recordCall(req, argsHash, audit.DecisionDeny, err.Error(), start)
		return nil, err
	}

	safeRes, err := e.redactor.Result(res)
	if err != nil {
		if lease != nil {
			_ = lease.Release()
		}
		e.recordCall(req, argsHash, audit.DecisionDeny, "failed to redact result", start)
		return nil, fmt.Errorf("%w: redact result: %v", envelope.ErrUpstreamFailure, err)
	}
	if lease != nil {
		_ = lease.Complete(safeRes)
	}
	e.recordCall(req, argsHash, audit.DecisionAllow, decision.Reason, start)
	return safeRes, nil
}

func (e *Engine) shouldDeduplicate(risk config.RiskLevel) bool {
	if e.opts.IdempotencyApplyTo == "all" {
		return true
	}
	return risk == config.RiskWrite || risk == config.RiskDestructive
}

func (e *Engine) lookupTool(name string) (envelope.ToolDef, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	def, ok := e.catalog[name]
	return def, ok
}

func (e *Engine) recordCall(req envelope.CallRequest, argsHash string, decision audit.Decision, reason string, start time.Time) {
	e.record(audit.Event{
		TraceID:   req.TraceID,
		SessionID: req.Session.SessionID,
		Principal: req.Session.Principal,
		Transport: string(req.Session.Transport),
		Method:    "tools/call",
		ToolName:  req.ToolName,
		Decision:  decision,
		Reason:    reason,
		ArgsHash:  argsHash,
		LatencyMs: time.Since(start).Milliseconds(),
	})
}

func (e *Engine) record(ev audit.Event) {
	_ = e.audit.Record(ev)
}
