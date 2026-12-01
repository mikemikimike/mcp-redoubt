package redact_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/redact"
)

func TestRedactor_RemovesSentinelAndPatternSecrets(t *testing.T) {
	t.Parallel()

	r := redact.New([]string{"super-secret-sentinel-token-42"})

	in := "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def and key sk-1234567890abcdef123456 and super-secret-sentinel-token-42"
	got := r.String(in)

	for _, leaked := range []string{"eyJhbGciOiJIUzI1NiJ9.abc.def", "sk-1234567890abcdef123456", "super-secret-sentinel-token-42"} {
		if contains(got, leaked) {
			t.Fatalf("redactor leaked %q in %q", leaked, got)
		}
	}

	res, err := r.Result(&envelope.CallResult{
		Content: []envelope.ContentBlock{json.RawMessage(`{"type":"text","text":"token=super-secret-sentinel-token-42"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if contains(string(res.Content[0]), "super-secret-sentinel-token-42") {
		t.Fatalf("Result() leaked sentinel secret: %q", res.Content[0])
	}
}

func TestRedactor_JSONPreservesTypesAndRejectsAmbiguity(t *testing.T) {
	t.Parallel()
	r := redact.New([]string{"sentinel-secret"})
	for _, raw := range []string{
		`{"nested":["sentinel-secret",true,null,9007199254740993]}`,
		`["sentinel-secret",false]`, `"sentinel-secret"`, `42`, `null`,
	} {
		t.Run(raw, func(t *testing.T) {
			got, err := r.JSON(json.RawMessage(raw))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != strings.ReplaceAll(raw, "sentinel-secret", "[REDACTED]") {
				t.Fatalf("JSON() = %s, want preserved types and exact numbers", got)
			}
		})
	}
	for _, raw := range []string{`{"bad":`, `{} {}`, `{"sentinel-secret":1,"[REDACTED]":2}`} {
		if _, err := r.JSON(json.RawMessage(raw)); err == nil {
			t.Errorf("JSON(%q) accepted invalid or ambiguous data", raw)
		}
	}
}

func TestRedactor_ResultCopiesAndFailsClosed(t *testing.T) {
	t.Parallel()
	r := redact.New([]string{"sentinel-secret"})
	in := &envelope.CallResult{
		IsError:           true,
		Content:           []envelope.ContentBlock{json.RawMessage(`{"type":"text","text":"sentinel-secret","annotations":{"audience":["user"]}}`)},
		StructuredContent: json.RawMessage(`{"nested":["sentinel-secret"]}`),
		Meta:              json.RawMessage(`{"note":"sentinel-secret"}`),
	}
	before, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.Result(in)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	safe, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) || !out.IsError || strings.Contains(string(safe), "sentinel-secret") {
		t.Fatalf("Result mutated input, lost error state or leaked: %s", safe)
	}
	for _, invalid := range []*envelope.CallResult{
		nil,
		{Content: []envelope.ContentBlock{json.RawMessage(`null`)}},
		{Content: []envelope.ContentBlock{json.RawMessage(`{"text":"missing type"}`)}},
		{Content: []envelope.ContentBlock{json.RawMessage(`{"type":"resource","resource":null}`)}},
		{StructuredContent: json.RawMessage(`{"incomplete":`)},
	} {
		if _, err := r.Result(invalid); err == nil {
			t.Errorf("Result accepted malformed input: %#v", invalid)
		}
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexString(s, sub) >= 0
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
