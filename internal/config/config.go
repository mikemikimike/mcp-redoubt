package config

import (
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// RiskLevel classifies a tool's operational impact.
type RiskLevel string

const (
	RiskRead        RiskLevel = "read"
	RiskWrite       RiskLevel = "write"
	RiskDestructive RiskLevel = "destructive"
)

// Effect defines the decision outcome of a policy rule.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// RuleConfig declares a policy rule evaluated in declaration order.
type RuleConfig struct {
	Name   string    `yaml:"name"`
	Tools  []string  `yaml:"tools"`
	Risk   RiskLevel `yaml:"risk"`
	Effect Effect    `yaml:"effect"`
	When   string    `yaml:"when,omitempty"`
}

// IdempotencyConfig controls retry-storm suppression and rate limiting.
type IdempotencyConfig struct {
	Mode              string        `yaml:"mode"`     // block | replay
	TTL               time.Duration `yaml:"ttl"`      // e.g. 30s
	ApplyTo           string        `yaml:"apply_to"` // mutations | all
	RequestsPerMinute float64       `yaml:"requests_per_minute"`
	Burst             int           `yaml:"burst"`
}

// HTTPConfig configures the Streamable HTTP edge listener.
type HTTPConfig struct {
	ListenAddr      string        `yaml:"listen_addr"`
	AllowRemote     bool          `yaml:"allow_remote"`
	AllowedOrigins  []string      `yaml:"allowed_origins"`
	BearerTokenEnv  string        `yaml:"bearer_token_env"`
	MaxRequestBytes int64         `yaml:"max_request_bytes"`
	SessionTimeout  time.Duration `yaml:"session_timeout"`
}

// UpstreamConfig configures the protected downstream MCP server.
type UpstreamConfig struct {
	AllowPrivateUpstream bool              `yaml:"allow_private_upstream"`
	Command              string            `yaml:"command"`
	Args                 []string          `yaml:"args"`
	AllowedBinaries      []string          `yaml:"allowed_binaries"`
	URL                  string            `yaml:"url"`
	BearerTokenEnv       string            `yaml:"bearer_token_env"`
	InjectEnv            map[string]string `yaml:"inject_env"`
}

// Config is the top-level declarative configuration for mcp-redoubt.
type Config struct {
	PinMode         string            `yaml:"pin_mode"` // enforce | tofu | audit
	StorePath       string            `yaml:"store_path"`
	AuditLogPath    string            `yaml:"audit_log_path"`
	MaxTools        int               `yaml:"max_tools"`
	MaxPayloadBytes int               `yaml:"max_payload_bytes"`
	RedactEnvVars   []string          `yaml:"redact_env_vars"`
	Idempotency     IdempotencyConfig `yaml:"idempotency"`
	HTTP            HTTPConfig        `yaml:"http"`
	Upstream        UpstreamConfig    `yaml:"upstream"`
	Rules           []RuleConfig      `yaml:"rules"`
}

// DefaultConfig returns secure fail-closed defaults.
func DefaultConfig() Config {
	return Config{
		PinMode:         "enforce",
		StorePath:       ".redoubt/state.db",
		MaxTools:        20,
		MaxPayloadBytes: 4 << 20, // 4 MiB
		Idempotency: IdempotencyConfig{
			Mode:              "block",
			TTL:               30 * time.Second,
			ApplyTo:           "mutations",
			RequestsPerMinute: 60,
			Burst:             10,
		},
		HTTP: HTTPConfig{
			ListenAddr:      "127.0.0.1:8080",
			MaxRequestBytes: 4 << 20,
			SessionTimeout:  15 * time.Minute,
		},
	}
}

// LoadFile reads, applies defaults, and validates a YAML config file.
func LoadFile(path string) (Config, error) {
	// #nosec G304 -- config path is explicitly provided by the operator via CLI flags.
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes YAML bytes into a validated Config.
func Parse(data []byte) (Config, error) {
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse yaml config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces invariants on security-sensitive settings.
func (c Config) Validate() error {
	switch c.PinMode {
	case "enforce", "tofu", "audit":
	default:
		return fmt.Errorf("invalid pin_mode %q (want enforce|tofu|audit)", c.PinMode)
	}
	if c.MaxTools <= 0 {
		return fmt.Errorf("max_tools must be > 0 (0 would disable the catalog budget check)")
	}
	if c.MaxPayloadBytes <= 0 {
		return fmt.Errorf("max_payload_bytes must be > 0")
	}
	switch c.Idempotency.Mode {
	case "block", "replay":
	default:
		return fmt.Errorf("invalid idempotency.mode %q (want block|replay)", c.Idempotency.Mode)
	}
	switch c.Idempotency.ApplyTo {
	case "mutations", "all":
	default:
		return fmt.Errorf("invalid idempotency.apply_to %q (want mutations|all)", c.Idempotency.ApplyTo)
	}
	if c.Idempotency.TTL < 0 {
		return fmt.Errorf("idempotency.ttl must be >= 0")
	}
	for i, r := range c.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("rules[%d].name must not be empty", i)
		}
		if len(r.Tools) == 0 {
			return fmt.Errorf("rules[%d] (%s) must declare at least one tool pattern", i, r.Name)
		}
		for j, pat := range r.Tools {
			if err := validateToolPattern(pat); err != nil {
				return fmt.Errorf("rules[%d] (%s) tools[%d]: %w", i, r.Name, j, err)
			}
		}
		if r.Effect != EffectAllow && r.Effect != EffectDeny {
			return fmt.Errorf("rules[%d] (%s) invalid effect %q", i, r.Name, r.Effect)
		}
		if r.Risk != "" && r.Risk != RiskRead && r.Risk != RiskWrite && r.Risk != RiskDestructive {
			return fmt.Errorf("rules[%d] (%s) invalid risk %q", i, r.Name, r.Risk)
		}
	}
	return nil
}

// validateToolPattern rejects empty or malformed path.Match globs at config load.
func validateToolPattern(pat string) error {
	if pat == "" {
		return fmt.Errorf("tool pattern must not be empty")
	}
	if _, err := path.Match(pat, ""); err != nil {
		return fmt.Errorf("invalid tool glob pattern %q: %w", pat, err)
	}
	return nil
}
