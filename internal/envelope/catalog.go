package envelope

import (
	"fmt"
	"strings"
)

// ValidateToolNames ensures a catalog has an unambiguous routing identity for
// every entry. Check the entire list before pinning any of its definitions.
func ValidateToolNames(tools []ToolDef) error {
	seen := make(map[string]struct{}, len(tools))
	for _, tool := range tools {
		if strings.TrimSpace(tool.Name) == "" {
			return fmt.Errorf("empty tool name")
		}
		if _, exists := seen[tool.Name]; exists {
			return fmt.Errorf("duplicate tool name %q", tool.Name)
		}
		seen[tool.Name] = struct{}{}
	}
	return nil
}
