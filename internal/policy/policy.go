package policy

import (
	"encoding/json"
	"fmt"
	"path"

	"cel.dev/cel-go/cel"
	"github.com/Oscarbol09/mcp-redoubt/internal/config"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

const celCostLimit = 10_000

// Decision describes the result of evaluating a CallRequest against configured rules.
type Decision struct {
	Allowed  bool
	RuleName string
	Risk     config.RiskLevel
	Reason   string
}

type compiledRule struct {
	cfg     config.RuleConfig
	program cel.Program
}

// Evaluator evaluates fail-closed tool authorization rules with optional CEL predicates.
type Evaluator struct {
	rules []compiledRule
}

// NewEvaluator compiles rule CEL expressions and returns a fail-closed policy evaluator.
func NewEvaluator(rules []config.RuleConfig) (*Evaluator, error) {
	env, err := cel.NewEnv(
		cel.Variable("tool", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("session", cel.MapType(cel.StringType, cel.StringType)),
		cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		return nil, fmt.Errorf("create cel env: %w", err)
	}

	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		for j, pat := range r.Tools {
			if err := validateToolPattern(pat); err != nil {
				return nil, fmt.Errorf("rule %q tools[%d]: %w", r.Name, j, err)
			}
		}
		cr := compiledRule{cfg: r}
		if r.When != "" {
			ast, iss := env.Compile(r.When)
			if iss != nil && iss.Err() != nil {
				return nil, fmt.Errorf("compile rule %q CEL %q: %w", r.Name, r.When, iss.Err())
			}
			if ast.OutputType() != cel.BoolType {
				return nil, fmt.Errorf("rule %q CEL expression must return bool, got %v", r.Name, ast.OutputType())
			}
			prg, err := env.Program(ast, cel.CostLimit(celCostLimit))
			if err != nil {
				return nil, fmt.Errorf("program rule %q: %w", r.Name, err)
			}
			cr.program = prg
		}
		compiled = append(compiled, cr)
	}

	return &Evaluator{rules: compiled}, nil
}

// Evaluate applies rules in order and defaults fail-closed to Deny when no rule matches.
func (e *Evaluator) Evaluate(req envelope.CallRequest, def envelope.ToolDef) Decision {
	inferredRisk := inferRisk(def)

	argsMap := map[string]any{}
	if len(req.Arguments) > 0 {
		var decoded any
		if err := json.Unmarshal(req.Arguments, &decoded); err != nil {
			return Decision{
				Allowed: false,
				Risk:    inferredRisk,
				Reason:  fmt.Sprintf("invalid JSON object arguments: %v", err),
			}
		}
		obj, ok := decoded.(map[string]any)
		if !ok {
			// JSON null unmarshals into a nil map without error, so the type is checked explicitly.
			return Decision{
				Allowed: false,
				Risk:    inferredRisk,
				Reason:  "invalid JSON object arguments: arguments must be a JSON object",
			}
		}
		argsMap = obj
	}

	for _, r := range e.rules {
		if !matchesAny(req.ToolName, r.cfg.Tools) {
			continue
		}

		risk := maxRisk(inferredRisk, r.cfg.Risk)

		if r.program != nil {
			vars := map[string]any{
				"tool": map[string]any{
					"name": req.ToolName,
					"risk": string(risk),
				},
				"session": map[string]string{
					"id":        req.Session.SessionID,
					"principal": req.Session.Principal,
					"transport": string(req.Session.Transport),
					"client":    req.Session.ClientName,
					"origin":    req.Session.Origin,
				},
				"args": argsMap,
			}
			val, _, err := r.program.Eval(vars)
			if err != nil {
				// Fail closed if predicate evaluation errors (e.g., missing field or cost cap).
				return Decision{
					Allowed:  false,
					RuleName: r.cfg.Name,
					Risk:     risk,
					Reason:   fmt.Sprintf("rule %q CEL evaluation error (fail-closed): %v", r.cfg.Name, err),
				}
			}
			matched, ok := val.Value().(bool)
			if !ok || !matched {
				continue
			}
		}

		allowed := r.cfg.Effect == config.EffectAllow
		reason := fmt.Sprintf("matched rule %q (%s)", r.cfg.Name, r.cfg.Effect)
		return Decision{
			Allowed:  allowed,
			RuleName: r.cfg.Name,
			Risk:     risk,
			Reason:   reason,
		}
	}

	return Decision{
		Allowed: false,
		Risk:    inferredRisk,
		Reason:  "no matching allow rule (default deny)",
	}
}

func inferRisk(def envelope.ToolDef) config.RiskLevel {
	if def.Destructive != nil && *def.Destructive {
		return config.RiskDestructive
	}
	if def.ReadOnly != nil && *def.ReadOnly {
		return config.RiskRead
	}
	return config.RiskWrite
}

// maxRisk returns the more severe of the inferred and rule-declared risk, so a rule can
// escalate but never downgrade a tool's annotated risk. An empty declared risk keeps inferred.
func maxRisk(inferred, declared config.RiskLevel) config.RiskLevel {
	if riskRank(declared) > riskRank(inferred) {
		return declared
	}
	return inferred
}

func riskRank(r config.RiskLevel) int {
	switch r {
	case config.RiskRead:
		return 1
	case config.RiskWrite:
		return 2
	case config.RiskDestructive:
		return 3
	default:
		return 0
	}
}

func matchesAny(name string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == "*" || pat == name {
			return true
		}
		// path.Match is OS-independent (/ is the only separator), so namespaced
		// tool names like "github/create_issue" match consistently on all platforms.
		if ok, err := path.Match(pat, name); err == nil && ok {
			return true
		}
	}
	return false
}

func validateToolPattern(pat string) error {
	if pat == "" {
		return fmt.Errorf("tool pattern must not be empty")
	}
	if _, err := path.Match(pat, ""); err != nil {
		return fmt.Errorf("invalid tool glob pattern %q: %w", pat, err)
	}
	return nil
}
