package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

const placeholder = "[REDACTED]"

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`\b(sk-[A-Za-z0-9]{16,})\b`),
	regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,})\b`),
	regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9-]{10,})\b`),
	regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// Redactor scrubs known secret values and common credential patterns before data leaves a trust boundary.
type Redactor struct {
	literals []string
}

// New creates a Redactor that scrubs explicit literal secrets and credential regex matches.
func New(literals []string) *Redactor {
	filtered := make([]string, 0, len(literals))
	for _, s := range literals {
		if len(s) >= 6 {
			filtered = append(filtered, s)
		}
	}
	return &Redactor{literals: filtered}
}

// FromEnvVars resolves non-empty environment variables by name and returns a Redactor guarding them.
func FromEnvVars(names []string) *Redactor {
	var secrets []string
	for _, name := range names {
		if val := strings.TrimSpace(os.Getenv(name)); len(val) >= 6 {
			secrets = append(secrets, val)
		}
	}
	return New(secrets)
}

// String redacts secret literals and patterns from s.
func (r *Redactor) String(s string) string {
	if s == "" || r == nil {
		return s
	}
	out := s
	for _, lit := range r.literals {
		if strings.Contains(out, lit) {
			out = strings.ReplaceAll(out, lit, placeholder)
		}
	}
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if strings.HasPrefix(strings.ToLower(m), "bearer ") {
				return m[:7] + placeholder
			}
			return placeholder
		})
	}
	return out
}

// Error sanitizes the public message while retaining errors.Is/As classification.
func (r *Redactor) Error(err error) error {
	if err == nil {
		return nil
	}
	return &safeError{cause: err, message: r.String(err.Error())}
}

type safeError struct {
	cause   error
	message string
}

func (e *safeError) Error() string { return e.message }
func (e *safeError) Unwrap() error { return e.cause }

// JSON scrubs JSON strings recursively, preserving numbers and value types.
func (r *Redactor) JSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode redaction input: %w", err)
	}
	// RawMessage may come from a replay store as well as the SDK boundary.
	if !json.Valid(raw) {
		return nil, fmt.Errorf("invalid JSON redaction input")
	}
	safe, err := r.value(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(safe)
}

func (r *Redactor) value(value any) (any, error) {
	switch v := value.(type) {
	case string:
		return r.String(v), nil
	case []any:
		for i, item := range v {
			safe, err := r.value(item)
			if err != nil {
				return nil, err
			}
			v[i] = safe
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			safeKey := r.String(key)
			if _, exists := out[safeKey]; exists {
				return nil, fmt.Errorf("redaction would merge JSON object keys")
			}
			safe, err := r.value(item)
			if err != nil {
				return nil, err
			}
			out[safeKey] = safe
		}
		return out, nil
	}
	return value, nil
}

// Result returns a copy with textual content and metadata scrubbed. Binary
// data/blob payloads retain their encoding, even when they resemble credentials.
func (r *Redactor) Result(res *envelope.CallResult) (*envelope.CallResult, error) {
	if res == nil {
		return nil, fmt.Errorf("missing tool result")
	}
	out := &envelope.CallResult{
		IsError: res.IsError,
		Content: make([]envelope.ContentBlock, len(res.Content)),
	}
	for i, b := range res.Content {
		var block map[string]json.RawMessage
		if err := json.Unmarshal(b, &block); err != nil || block == nil {
			return nil, fmt.Errorf("invalid tool content object")
		}
		var kind string
		if err := json.Unmarshal(block["type"], &kind); err != nil || kind == "" {
			return nil, fmt.Errorf("missing tool content type")
		}
		for key, field := range block {
			if key == "type" || key == "mimeType" || (key == "data" && (kind == "image" || kind == "audio")) {
				continue
			}
			if key == "resource" && kind == "resource" {
				var resource map[string]json.RawMessage
				if err := json.Unmarshal(field, &resource); err != nil || resource == nil {
					return nil, fmt.Errorf("invalid embedded resource")
				}
				for name, value := range resource {
					if name == "blob" || name == "mimeType" {
						continue
					}
					safe, err := r.JSON(value)
					if err != nil {
						return nil, err
					}
					resource[name] = safe
				}
				var err error
				block[key], err = json.Marshal(resource)
				if err != nil {
					return nil, err
				}
				continue
			}
			safe, err := r.JSON(field)
			if err != nil {
				return nil, err
			}
			block[key] = safe
		}
		var err error
		out.Content[i], err = json.Marshal(block)
		if err != nil {
			return nil, err
		}
	}
	var err error
	out.StructuredContent, err = r.JSON(res.StructuredContent)
	if err != nil {
		return nil, err
	}
	out.Meta, err = r.JSON(res.Meta)
	if err != nil {
		return nil, err
	}
	return out, nil
}
