package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
	"github.com/gowebpki/jcs"
)

// Mode controls how Verifier handles unpinned or mutated tool definitions.
type Mode string

const (
	// ModeEnforce blocks any unpinned tool or schema mutation (fail-closed).
	ModeEnforce Mode = "enforce"
	// ModeTOFU pins unseen tools on first observation and blocks subsequent mutations.
	ModeTOFU Mode = "tofu"
	// ModeAudit records schema drift without blocking execution.
	ModeAudit Mode = "audit"
)

// DriftFinding describes a mismatch between a pinned digest and the live tool definition.
type DriftFinding struct {
	ToolName     string
	ExpectedHash string
	ActualHash   string
	Unpinned     bool
}

// HashTool computes a deterministic SHA-256 digest over RFC 8785 canonicalized tool metadata.
func HashTool(def envelope.ToolDef) (string, error) {
	schema := bytes.TrimSpace(def.InputSchema)
	if len(schema) == 0 {
		schema = []byte(`{}`)
	}
	payload := struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		InputSchema json.RawMessage `json:"inputSchema"`
		ReadOnly    *bool           `json:"readOnlyHint,omitempty"`
		Destructive *bool           `json:"destructiveHint,omitempty"`
	}{
		Name:        def.Name,
		Description: def.Description,
		InputSchema: json.RawMessage(schema),
		ReadOnly:    def.ReadOnly,
		Destructive: def.Destructive,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal tool %q: %w", def.Name, err)
	}
	return HashCanonicalJSON(raw)
}

// HashArgs computes a deterministic SHA-256 digest over RFC 8785 canonicalized tool arguments.
func HashArgs(args json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 {
		trimmed = []byte(`{}`)
	}
	return HashCanonicalJSON(trimmed)
}

// HashCanonicalJSON canonicalizes raw JSON per RFC 8785 and returns its prefixed SHA-256 digest.
func HashCanonicalJSON(raw []byte) (string, error) {
	canon, err := jcs.Transform(raw)
	if err != nil {
		return "", fmt.Errorf("jcs canonicalize: %w", err)
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Verifier enforces schema pinning against a PinStore.
type Verifier struct {
	store store.Store
	mode  Mode
}

// NewVerifier constructs a Verifier; invalid/empty mode defaults fail-closed to ModeEnforce.
func NewVerifier(st store.Store, mode Mode) *Verifier {
	switch mode {
	case ModeEnforce, ModeTOFU, ModeAudit:
	default:
		mode = ModeEnforce
	}
	return &Verifier{store: st, mode: mode}
}

// PinAll computes and persists canonical hashes for all supplied tools.
func (v *Verifier) PinAll(tools []envelope.ToolDef) error {
	if err := envelope.ValidateToolNames(tools); err != nil {
		return fmt.Errorf("%w: %v", envelope.ErrSchemaDrift, err)
	}
	for _, def := range tools {
		h, err := HashTool(def)
		if err != nil {
			return err
		}
		if err := v.store.PutPin(def.Name, h); err != nil {
			return fmt.Errorf("store pin for %q: %w", def.Name, err)
		}
	}
	return nil
}

// VerifyTool checks a single tool against the pinned baseline and fails closed on drift.
func (v *Verifier) VerifyTool(def envelope.ToolDef) error {
	if err := envelope.ValidateToolNames([]envelope.ToolDef{def}); err != nil {
		return fmt.Errorf("%w: %v", envelope.ErrSchemaDrift, err)
	}
	actual, err := HashTool(def)
	if err != nil {
		return fmt.Errorf("%w: %v", envelope.ErrSchemaDrift, err)
	}

	expected, ok, err := v.observePin(def.Name, actual)
	if err != nil {
		return fmt.Errorf("lookup pin for %q: %w", def.Name, err)
	}

	if !ok {
		switch v.mode {
		case ModeAudit:
			return nil
		default:
			return fmt.Errorf("%w: tool %q is not pinned (digest %s)", envelope.ErrSchemaDrift, def.Name, actual)
		}
	}

	if expected != actual {
		if v.mode == ModeAudit {
			return nil
		}
		return fmt.Errorf("%w: tool %q digest changed (expected %s, got %s)", envelope.ErrSchemaDrift, def.Name, expected, actual)
	}

	return nil
}

// VerifyCatalog verifies every tool in a tools/list response and reports drift findings.
func (v *Verifier) VerifyCatalog(tools []envelope.ToolDef) ([]DriftFinding, error) {
	if err := envelope.ValidateToolNames(tools); err != nil {
		return nil, fmt.Errorf("%w: %v", envelope.ErrSchemaDrift, err)
	}
	var findings []DriftFinding
	for _, def := range tools {
		actual, err := HashTool(def)
		if err != nil {
			return findings, fmt.Errorf("%w: %v", envelope.ErrSchemaDrift, err)
		}
		expected, ok, err := v.observePin(def.Name, actual)
		if err != nil {
			return findings, err
		}
		if !ok {
			findings = append(findings, DriftFinding{
				ToolName:   def.Name,
				ActualHash: actual,
				Unpinned:   true,
			})
			continue
		}
		if expected != actual {
			findings = append(findings, DriftFinding{
				ToolName:     def.Name,
				ExpectedHash: expected,
				ActualHash:   actual,
			})
		}
	}
	if len(findings) > 0 && v.mode != ModeAudit {
		return findings, fmt.Errorf("%w: %d tool(s) failed schema pin verification", envelope.ErrSchemaDrift, len(findings))
	}
	return findings, nil
}

// TOFU observation must choose the winner in the store, not in a verifier-local
// lock: distinct verifiers can share the same persistent pin baseline.
func (v *Verifier) observePin(name, actual string) (string, bool, error) {
	if v.mode == ModeTOFU {
		expected, _, err := v.store.PutPinIfAbsent(name, actual)
		return expected, err == nil, err
	}
	return v.store.GetPin(name)
}
