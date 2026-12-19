package policy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/policy"
)

func TestEvaluator_FailClosedAndCELPredicates(t *testing.T) {
	t.Parallel()

	rules := []config.RuleConfig{
		{
			Name:   "deny-prod-delete",
			Tools:  []string{"delete_*"},
			Risk:   config.RiskDestructive,
			Effect: config.EffectDeny,
		},
		{
			Name:   "allow-safe-reads",
			Tools:  []string{"echo", "read_*"},
			Risk:   config.RiskRead,
			Effect: config.EffectAllow,
		},
		{
			Name:   "allow-write-non-system-keys",
			Tools:  []string{"write_note"},
			Risk:   config.RiskWrite,
			Effect: config.EffectAllow,
			When:   `!args.key.startsWith("sys_")`,
		},
	}

	eval, err := policy.NewEvaluator(rules)
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}

	readOnly := true
	tests := []struct {
		name      string
		tool      envelope.ToolDef
		args      string
		wantAllow bool
		wantRisk  config.RiskLevel
	}{
		{
			name:      "explicit allow matches echo",
			tool:      envelope.ToolDef{Name: "echo", ReadOnly: &readOnly},
			args:      `{"message":"hi"}`,
			wantAllow: true,
			wantRisk:  config.RiskRead,
		},
		{
			name:      "explicit deny blocks delete_note",
			tool:      envelope.ToolDef{Name: "delete_note"},
			args:      `{"key":"welcome"}`,
			wantAllow: false,
			wantRisk:  config.RiskDestructive,
		},
		{
			name:      "CEL condition allows normal write_note",
			tool:      envelope.ToolDef{Name: "write_note"},
			args:      `{"key":"todo","value":"1"}`,
			wantAllow: true,
			wantRisk:  config.RiskWrite,
		},
		{
			name:      "CEL condition fails closed for sys_ key",
			tool:      envelope.ToolDef{Name: "write_note"},
			args:      `{"key":"sys_admin","value":"1"}`,
			wantAllow: false,
			wantRisk:  config.RiskWrite,
		},
		{
			name:      "unmatched tool fails closed by default",
			tool:      envelope.ToolDef{Name: "unknown_tool"},
			args:      `{}`,
			wantAllow: false,
			wantRisk:  config.RiskWrite,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dec := eval.Evaluate(envelope.CallRequest{
				Session:   envelope.SessionContext{SessionID: "s1", Transport: envelope.TransportStdio},
				ToolName:  tc.tool.Name,
				Arguments: json.RawMessage(tc.args),
			}, tc.tool)
			if dec.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v (reason=%s), want %v", dec.Allowed, dec.Reason, tc.wantAllow)
			}
			if dec.Risk != tc.wantRisk {
				t.Fatalf("Risk = %q, want %q", dec.Risk, tc.wantRisk)
			}
		})
	}
}

func TestEvaluator_RuleRiskCannotDowngradeInferredRisk(t *testing.T) {
	t.Parallel()

	eval, err := policy.NewEvaluator([]config.RuleConfig{
		{Name: "allow-as-read", Tools: []string{"*"}, Risk: config.RiskRead, Effect: config.EffectAllow},
	})
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}

	yes := true
	tests := []struct {
		name     string
		tool     envelope.ToolDef
		wantRisk config.RiskLevel
	}{
		{"destructive tool stays destructive", envelope.ToolDef{Name: "drop", Destructive: &yes}, config.RiskDestructive},
		{"unannotated write tool stays write", envelope.ToolDef{Name: "put"}, config.RiskWrite},
		{"read-only tool stays read", envelope.ToolDef{Name: "get", ReadOnly: &yes}, config.RiskRead},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dec := eval.Evaluate(envelope.CallRequest{
				Session:   envelope.SessionContext{SessionID: "s1", Transport: envelope.TransportStdio},
				ToolName:  tc.tool.Name,
				Arguments: json.RawMessage(`{}`),
			}, tc.tool)
			if dec.Risk != tc.wantRisk {
				t.Fatalf("Risk = %q, want %q", dec.Risk, tc.wantRisk)
			}
		})
	}
}

func TestEvaluator_RuleRiskMayEscalate(t *testing.T) {
	t.Parallel()

	eval, err := policy.NewEvaluator([]config.RuleConfig{
		{Name: "escalate", Tools: []string{"*"}, Risk: config.RiskDestructive, Effect: config.EffectAllow},
	})
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}
	dec := eval.Evaluate(envelope.CallRequest{ToolName: "get", Arguments: json.RawMessage(`{}`)}, envelope.ToolDef{Name: "get"})
	if dec.Risk != config.RiskDestructive {
		t.Fatalf("Risk = %q, want destructive", dec.Risk)
	}
}

func TestEvaluator_RejectsNonObjectArguments(t *testing.T) {
	t.Parallel()

	eval, err := policy.NewEvaluator([]config.RuleConfig{
		{Name: "allow-all", Tools: []string{"*"}, Effect: config.EffectAllow},
	})
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}

	tests := []struct {
		name      string
		args      string
		wantAllow bool
	}{
		{"null is rejected", `null`, false},
		{"null with whitespace is rejected", " null\n", false},
		{"array is rejected", `[]`, false},
		{"string is rejected", `"x"`, false},
		{"number is rejected", `1`, false},
		{"empty object is allowed", `{}`, true},
		{"absent arguments are allowed", ``, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dec := eval.Evaluate(envelope.CallRequest{
				ToolName:  "echo",
				Arguments: json.RawMessage(tc.args),
			}, envelope.ToolDef{Name: "echo"})
			if dec.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v (reason=%s), want %v", dec.Allowed, dec.Reason, tc.wantAllow)
			}
		})
	}
}

func TestEvaluator_NamespacedToolGlobs(t *testing.T) {
	t.Parallel()

	rules := []config.RuleConfig{
		{
			Name:   "allow-github-namespace",
			Tools:  []string{"github/*"},
			Risk:   config.RiskWrite,
			Effect: config.EffectAllow,
		},
		{
			Name:   "allow-fs-backslash-prefix",
			Tools:  []string{"fs*"},
			Risk:   config.RiskRead,
			Effect: config.EffectAllow,
		},
		{
			Name:   "allow-all-wildcard",
			Tools:  []string{"*"},
			Risk:   config.RiskRead,
			Effect: config.EffectAllow,
		},
	}

	eval, err := policy.NewEvaluator(rules)
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}

	tests := []struct {
		name      string
		toolName  string
		wantAllow bool
		wantRule  string
	}{
		{
			name:      "slash namespace matches github/*",
			toolName:  "github/create_issue",
			wantAllow: true,
			wantRule:  "allow-github-namespace",
		},
		{
			name:      "unrelated namespace does not match github/*",
			toolName:  "gitlab/create_issue",
			wantAllow: true, // falls through to "*"
			wantRule:  "allow-all-wildcard",
		},
		{
			name:      "backslash tool name matches fs* without OS separator semantics",
			toolName:  `fs\read`,
			wantAllow: true,
			wantRule:  "allow-fs-backslash-prefix",
		},
		{
			name:      "star wildcard matches namespaced tool via explicit * rule",
			toolName:  "vendor/pkg/tool",
			wantAllow: true,
			wantRule:  "allow-all-wildcard",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dec := eval.Evaluate(envelope.CallRequest{
				Session:   envelope.SessionContext{SessionID: "s1", Transport: envelope.TransportStdio},
				ToolName:  tc.toolName,
				Arguments: json.RawMessage(`{}`),
			}, envelope.ToolDef{Name: tc.toolName})
			if dec.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v (reason=%s), want %v", dec.Allowed, dec.Reason, tc.wantAllow)
			}
			if dec.RuleName != tc.wantRule {
				t.Fatalf("RuleName = %q, want %q (reason=%s)", dec.RuleName, tc.wantRule, dec.Reason)
			}
		})
	}
}

func TestEvaluator_RejectsInvalidToolGlobs(t *testing.T) {
	t.Parallel()

	_, err := policy.NewEvaluator([]config.RuleConfig{{
		Name:   "bad-glob",
		Tools:  []string{"delete_[*"},
		Effect: config.EffectDeny,
	}})
	if err == nil {
		t.Fatal("NewEvaluator() expected error for malformed tool glob, got nil")
	}
	if !strings.Contains(err.Error(), "invalid tool glob pattern") {
		t.Fatalf("NewEvaluator() error = %v, want invalid tool glob pattern", err)
	}

	_, err = policy.NewEvaluator([]config.RuleConfig{{
		Name:   "empty-glob",
		Tools:  []string{""},
		Effect: config.EffectAllow,
	}})
	if err == nil {
		t.Fatal("NewEvaluator() expected error for empty tool pattern, got nil")
	}
}

func TestEvaluator_StarDoesNotCrossSlashUnlessExplicitStarRule(t *testing.T) {
	t.Parallel()

	eval, err := policy.NewEvaluator([]config.RuleConfig{{
		Name:   "prefix-only",
		Tools:  []string{"delete_*"},
		Effect: config.EffectAllow,
		Risk:   config.RiskDestructive,
	}})
	if err != nil {
		t.Fatalf("NewEvaluator() error: %v", err)
	}

	dec := eval.Evaluate(envelope.CallRequest{
		Session:   envelope.SessionContext{SessionID: "s1", Transport: envelope.TransportStdio},
		ToolName:  "delete/note",
		Arguments: json.RawMessage(`{}`),
	}, envelope.ToolDef{Name: "delete/note"})
	if dec.Allowed {
		t.Fatalf("delete_* must not match slash-separated name; got allow (%s)", dec.Reason)
	}
}
