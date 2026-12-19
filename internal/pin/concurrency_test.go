package pin_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/pin"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
)

// Force the old read-then-write path to observe two missing pins. An atomic
// store operation does not use this split read and therefore needs no barrier.
type simultaneousMissingPins struct {
	store.Store
	reads sync.WaitGroup
}

func (s *simultaneousMissingPins) GetPin(name string) (string, bool, error) {
	hash, found, err := s.Store.GetPin(name)
	s.reads.Done()
	s.reads.Wait()
	return hash, found, err
}

func TestVerifier_ConcurrentFirstObservation(t *testing.T) {
	for _, adapter := range []string{"memory", "bbolt"} {
		for _, catalog := range []bool{false, true} {
			for _, same := range []bool{false, true} {
				name := adapter
				if catalog {
					name += "/catalog"
				} else {
					name += "/tool"
				}
				if same {
					name += "/identical"
				} else {
					name += "/conflicting"
				}
				t.Run(name, func(t *testing.T) {
					var st store.Store = store.NewMemoryStore()
					if adapter == "bbolt" {
						var err error
						st, err = store.OpenBoltStore(filepath.Join(t.TempDir(), "pins.db"))
						if err != nil {
							t.Fatal(err)
						}
					}
					defer func() { _ = st.Close() }()
					barrier := &simultaneousMissingPins{Store: st}
					barrier.reads.Add(2)
					defs := []envelope.ToolDef{
						{Name: "echo", Description: "first", InputSchema: json.RawMessage(`{"type":"object"}`)},
						{Name: "echo", Description: "second", InputSchema: json.RawMessage(`{"type":"object"}`)},
					}
					if same {
						defs[1] = defs[0]
					}
					type result struct {
						index int
						err   error
					}
					results := make(chan result, 2)
					for i, def := range defs {
						go func() {
							v := pin.NewVerifier(barrier, pin.ModeTOFU)
							var err error
							if catalog {
								_, err = v.VerifyCatalog([]envelope.ToolDef{def})
							} else {
								err = v.VerifyTool(def)
							}
							results <- result{i, err}
						}()
					}
					accepted := 0
					for range 2 {
						r := <-results
						if r.err == nil {
							accepted++
							pinned, found, lookupErr := st.GetPin("echo")
							want, err := pin.HashTool(defs[r.index])
							if err != nil {
								t.Fatal(err)
							}
							if lookupErr != nil || !found || pinned != want {
								t.Errorf("accepted schema is not pinned: %s, want %s (err %v)", pinned, want, lookupErr)
							}
						} else if !errors.Is(r.err, envelope.ErrSchemaDrift) {
							t.Errorf("unexpected error: %v", r.err)
						}
					}
					wantAccepted := 1
					if same {
						wantAccepted = 2
					}
					if accepted != wantAccepted {
						t.Fatalf("accepted %d observations, want %d", accepted, wantAccepted)
					}
				})
			}
		}
	}
}

func TestVerifier_RejectsAmbiguousNamesBeforeWritingPins(t *testing.T) {
	for _, mode := range []pin.Mode{pin.ModeTOFU, pin.ModeEnforce, pin.ModeAudit} {
		for _, name := range []string{"", " \t"} {
			st := store.NewMemoryStore()
			if err := pin.NewVerifier(st, mode).VerifyTool(envelope.ToolDef{Name: name}); !errors.Is(err, envelope.ErrSchemaDrift) {
				t.Errorf("mode %s accepted empty identity: %v", mode, err)
			}
		}
		for _, tools := range [][]envelope.ToolDef{
			{{Name: "valid"}, {Name: ""}},
			{{Name: "valid"}, {Name: " \t"}},
			{{Name: "duplicate"}, {Name: "duplicate"}},
		} {
			for _, approve := range []bool{false, true} {
				st := store.NewMemoryStore()
				v := pin.NewVerifier(st, mode)
				var err error
				if approve {
					err = v.PinAll(tools)
				} else {
					_, err = v.VerifyCatalog(tools)
				}
				if err == nil {
					t.Errorf("mode %s approve=%v accepted ambiguous catalog: %+v", mode, approve, tools)
				}
				pins, lookupErr := st.ListPins()
				if lookupErr != nil || len(pins) != 0 {
					t.Errorf("invalid catalog partially wrote pins: %v (%v)", pins, lookupErr)
				}
			}
		}
	}
}

type failedAtomicPin struct {
	store.Store
	err error
}

func (s failedAtomicPin) PutPinIfAbsent(string, string) (string, bool, error) {
	return "", false, s.err
}

func TestVerifier_AtomicPinFailureIsNotAccepted(t *testing.T) {
	want := errors.New("pin storage unavailable")
	st := failedAtomicPin{Store: store.NewMemoryStore(), err: want}
	v := pin.NewVerifier(st, pin.ModeTOFU)
	def := envelope.ToolDef{Name: "echo"}
	if err := v.VerifyTool(def); !errors.Is(err, want) {
		t.Errorf("VerifyTool error=%v, want store failure", err)
	}
	if _, err := v.VerifyCatalog([]envelope.ToolDef{def}); !errors.Is(err, want) {
		t.Errorf("VerifyCatalog error=%v, want store failure", err)
	}
}
