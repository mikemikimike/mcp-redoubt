package scanner_test

import (
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/scanner"
	"testing"
)

func TestScanCatalog_RejectsEmptyAndDuplicateNames(t *testing.T) {
	for _, names := range [][]string{{""}, {" \t"}, {"echo", "echo"}} {
		var tools []envelope.ToolDef
		for _, name := range names {
			tools = append(tools, envelope.ToolDef{Name: name})
		}
		if !scanner.HasBlocking(scanner.ScanCatalog(tools, 10)) {
			t.Errorf("accepted ambiguous names: %q", names)
		}
	}
	if scanner.HasBlocking(scanner.ScanCatalog([]envelope.ToolDef{{Name: "echo"}, {Name: "Echo"}}, 10)) {
		t.Fatal("distinct names were conflated")
	}
}
