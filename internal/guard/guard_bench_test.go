package guard_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/audit"
	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/guard"
	"github.com/Oscarbol09/mcp-redoubt/internal/idempotency"
	"github.com/Oscarbol09/mcp-redoubt/internal/pin"
	"github.com/Oscarbol09/mcp-redoubt/internal/policy"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
)

type benchUpstream struct{}

func (benchUpstream) ListTools(context.Context) ([]envelope.ToolDef, error) {
	ro := true
	return []envelope.ToolDef{{
		Name:        "echo",
		Description: "Echoes text.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"message":{"type":"string"}}}`),
		ReadOnly:    &ro,
	}}, nil
}

func (benchUpstream) CallTool(context.Context, string, json.RawMessage) (*envelope.CallResult, error) {
	return &envelope.CallResult{
		Content: []envelope.ContentBlock{json.RawMessage(`{"type":"text","text":"ok"}`)},
	}, nil
}

func (benchUpstream) Close() error { return nil }

func BenchmarkGuardEngine_AllowReadCall(b *testing.B) {
	st := store.NewMemoryStore()
	verifier := pin.NewVerifier(st, pin.ModeTOFU)
	eval, err := policy.NewEvaluator([]config.RuleConfig{
		{Name: "allow-echo", Tools: []string{"echo"}, Risk: config.RiskRead, Effect: config.EffectAllow},
	})
	if err != nil {
		b.Fatal(err)
	}
	breaker := idempotency.NewBreaker(st, idempotency.Options{
		TTL:               30 * time.Second,
		Mode:              idempotency.ModeBlock,
		RequestsPerMinute: 1_000_000,
		Burst:             1_000_000,
	})
	engine := guard.NewEngine(benchUpstream{}, verifier, eval, breaker, redact.New(nil), audit.NopSink{}, guard.Options{MaxTools: 20})

	ctx := context.Background()
	sess := envelope.SessionContext{SessionID: "bench-sess", Transport: envelope.TransportInMemory}
	if _, err := engine.ListTools(ctx, sess); err != nil {
		b.Fatal(err)
	}

	req := envelope.CallRequest{
		TraceID:   "trace-bench",
		Session:   sess,
		ToolName:  "echo",
		Arguments: json.RawMessage(`{"message":"hello"}`),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := engine.CallTool(ctx, req); err != nil {
			b.Fatal(err)
		}
	}
}
