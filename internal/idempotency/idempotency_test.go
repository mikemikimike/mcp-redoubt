package idempotency_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/idempotency"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
)

func TestBreaker_BlocksOrReplaysDuplicatesAndRateLimits(t *testing.T) {
	t.Parallel()

	t.Run("block mode suppresses duplicate retry storm", func(t *testing.T) {
		t.Parallel()
		st := store.NewMemoryStore()
		b := idempotency.NewBreaker(st, idempotency.Options{
			TTL:               10 * time.Second,
			Mode:              idempotency.ModeBlock,
			RequestsPerMinute: 600,
			Burst:             50,
		})

		now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)
		lease, replayed, err := b.AcquireAt("s1", "write_note", "sha256:aaa", now)
		if err != nil || replayed != nil {
			t.Fatalf("first AcquireAt() = (%v, %v, %v)", lease, replayed, err)
		}

		if cerr := lease.Complete(&envelope.CallResult{Content: []envelope.ContentBlock{json.RawMessage(`{"type":"text","text":"ok"}`)}}); cerr != nil {
			t.Fatalf("Complete() error: %v", cerr)
		}

		_, _, err = b.AcquireAt("s1", "write_note", "sha256:aaa", now.Add(2*time.Second))
		if !errors.Is(err, envelope.ErrDuplicateCall) {
			t.Fatalf("duplicate AcquireAt() err = %v, want %v", err, envelope.ErrDuplicateCall)
		}
	})

	t.Run("replay mode returns cached result without upstream hit", func(t *testing.T) {
		t.Parallel()
		st := store.NewMemoryStore()
		b := idempotency.NewBreaker(st, idempotency.Options{
			TTL:               10 * time.Second,
			Mode:              idempotency.ModeReplay,
			RequestsPerMinute: 600,
			Burst:             50,
		})

		now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)
		lease, _, err := b.AcquireAt("s1", "write_note", "sha256:bbb", now)
		if err != nil {
			t.Fatalf("AcquireAt() error: %v", err)
		}
		want := &envelope.CallResult{Content: []envelope.ContentBlock{json.RawMessage(`{"type":"text","text":"wrote x"}`)}}
		if cerr := lease.Complete(want); cerr != nil {
			t.Fatalf("Complete() error: %v", cerr)
		}

		_, replayed, err := b.AcquireAt("s1", "write_note", "sha256:bbb", now.Add(2*time.Second))
		if err != nil {
			t.Fatalf("replay AcquireAt() error: %v", err)
		}
		if replayed == nil || len(replayed.Content) == 0 || string(replayed.Content[0]) != `{"type":"text","text":"wrote x"}` {
			t.Fatalf("unexpected replayed result: %+v", replayed)
		}
	})

	t.Run("rate limit enforces burst cap per session", func(t *testing.T) {
		t.Parallel()
		st := store.NewMemoryStore()
		b := idempotency.NewBreaker(st, idempotency.Options{
			TTL:               10 * time.Second,
			Mode:              idempotency.ModeBlock,
			RequestsPerMinute: 60,
			Burst:             2,
		})

		if err := b.AllowRate("s-burst"); err != nil {
			t.Fatalf("1st AllowRate() unexpected error: %v", err)
		}
		if err := b.AllowRate("s-burst"); err != nil {
			t.Fatalf("2nd AllowRate() unexpected error: %v", err)
		}
		if err := b.AllowRate("s-burst"); !errors.Is(err, envelope.ErrRateLimited) {
			t.Fatalf("3rd AllowRate() err = %v, want %v", err, envelope.ErrRateLimited)
		}
	})
}

var _ = json.RawMessage{}
