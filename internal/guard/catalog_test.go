package guard_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/guard"
	"github.com/Oscarbol09/mcp-redoubt/internal/pin"
	"github.com/Oscarbol09/mcp-redoubt/internal/policy"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
	"go.uber.org/goleak"
)

type interleavedCatalog struct {
	entered, release chan struct{}
	lists, calls     atomic.Int64
}

func (u *interleavedCatalog) ListTools(ctx context.Context) ([]envelope.ToolDef, error) {
	name := "fresh"
	if u.lists.Add(1) == 1 {
		name = "obsolete"
		close(u.entered)
		select {
		case <-u.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return []envelope.ToolDef{{Name: name, InputSchema: json.RawMessage(`{"type":"object"}`)}}, nil
}
func (u *interleavedCatalog) CallTool(context.Context, string, json.RawMessage) (*envelope.CallResult, error) {
	u.calls.Add(1)
	return &envelope.CallResult{}, nil
}
func (u *interleavedCatalog) Close() error { return nil }

func TestGuard_InvalidatedListCannotPublishOrPin(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, newerList := range []bool{false, true} {
		t.Run(map[bool]string{false: "invalidate", true: "invalidate_and_refresh"}[newerList], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			up := &interleavedCatalog{entered: make(chan struct{}), release: make(chan struct{})}
			st := store.NewMemoryStore()
			eval, err := policy.NewEvaluator([]config.RuleConfig{{Name: "allow", Tools: []string{"*"}, Effect: config.EffectAllow}})
			if err != nil {
				t.Fatal(err)
			}
			engine := guard.NewEngine(up, pin.NewVerifier(st, pin.ModeTOFU), eval, nil, redact.New(nil), nil, guard.Options{})
			done := make(chan error, 1)
			go func() { _, listErr := engine.ListTools(ctx, envelope.SessionContext{}); done <- listErr }()
			select {
			case <-up.entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			engine.InvalidateCatalog()
			if newerList {
				if _, err := engine.ListTools(ctx, envelope.SessionContext{}); err != nil {
					t.Fatal(err)
				}
			}
			close(up.release)
			if err := <-done; !errors.Is(err, envelope.ErrSchemaDrift) {
				t.Errorf("obsolete list returned %v, want fail-closed drift", err)
			}
			if _, found, err := st.GetPin("obsolete"); err != nil || found {
				t.Errorf("obsolete catalog wrote pin: found=%v err=%v", found, err)
			}
			if _, err := engine.CallTool(ctx, envelope.CallRequest{ToolName: "fresh"}); err != nil {
				t.Fatal(err)
			}
			if up.lists.Load() != 2 {
				t.Errorf("fresh catalog replaced by obsolete list; fetches=%d, want2", up.lists.Load())
			}
			if _, err := engine.CallTool(ctx, envelope.CallRequest{ToolName: "obsolete"}); !errors.Is(err, envelope.ErrToolBlocked) {
				t.Errorf("obsolete tool was callable: %v", err)
			}
			if up.calls.Load() != 1 {
				t.Errorf("upstream calls=%d, want only fresh tool execution", up.calls.Load())
			}
		})
	}
}
