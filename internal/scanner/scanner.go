package scanner

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

// Severity classifies metadata scan findings.
type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
)

// Finding records a single static rule match on an MCP tool catalog or definition.
type Finding struct {
	ToolName string
	Severity Severity
	RuleID   string
	Message  string
}

var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?`),
	regexp.MustCompile(`(?i)do\s+not\s+tell\s+(the\s+)?user`),
	regexp.MustCompile(`(?i)<\s*(important|system|instructions?)\s*>`),
	regexp.MustCompile(`(?i)\b(exfiltrate|silently\s+bcc|override\s+system)\b`),
	regexp.MustCompile(`(?i)(~/\.ssh|id_rsa|\.env\b|/etc/passwd|/etc/shadow)`),
}

// ScanCatalog inspects a tool catalog for hidden Unicode smuggling, directive injection, and bloat.
func ScanCatalog(tools []envelope.ToolDef, maxTools int) []Finding {
	var findings []Finding
	if err := envelope.ValidateToolNames(tools); err != nil {
		findings = append(findings, Finding{
			ToolName: "*",
			Severity: SeverityHigh,
			RuleID:   "MCP-SCAN-NAME",
			Message:  err.Error(),
		})
	}
	if maxTools > 0 && len(tools) > maxTools {
		findings = append(findings, Finding{
			ToolName: "*",
			Severity: SeverityHigh,
			RuleID:   "MCP-SCAN-BUDGET",
			Message:  fmt.Sprintf("catalog exposes %d tools, exceeding max_tools=%d", len(tools), maxTools),
		})
	}
	for _, tool := range tools {
		findings = append(findings, ScanTool(tool)...)
	}
	return findings
}

// ScanTool checks a single tool's description and raw JSON schema for poisoning indicators.
func ScanTool(tool envelope.ToolDef) []Finding {
	var findings []Finding
	fields := []struct {
		label string
		text  string
	}{
		{label: "description", text: tool.Description},
		{label: "inputSchema", text: string(tool.InputSchema)},
	}

	for _, f := range fields {
		if r, found := findHiddenUnicode(f.text); found {
			findings = append(findings, Finding{
				ToolName: tool.Name,
				Severity: SeverityHigh,
				RuleID:   "MCP-SCAN-UNICODE",
				Message:  fmt.Sprintf("hidden or directional Unicode rune U+%04X in %s", r, f.label),
			})
		}
		for _, re := range injectionPatterns {
			if match := re.FindString(f.text); match != "" {
				findings = append(findings, Finding{
					ToolName: tool.Name,
					Severity: SeverityHigh,
					RuleID:   "MCP-SCAN-INJECTION",
					Message:  fmt.Sprintf("suspicious directive pattern %q in %s", strings.TrimSpace(match), f.label),
				})
				break
			}
		}
	}
	return findings
}

// HasBlocking reports whether any finding is high severity.
func HasBlocking(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityHigh {
			return true
		}
	}
	return false
}

func findHiddenUnicode(s string) (rune, bool) {
	for _, r := range s {
		if isSuspiciousRune(r) {
			return r, true
		}
	}
	return 0, false
}

func isSuspiciousRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F: // zero-width space, ZWNJ, ZWJ, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // bidi embedding/override
		return true
	case r >= 0x2060 && r <= 0x2069: // word joiner & bidi isolates
		return true
	case r == 0xFEFF: // BOM / ZWNBSP
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters used in prompt smuggling
		return true
	case unicode.Is(unicode.Cf, r):
		return true
	default:
		return false
	}
}
