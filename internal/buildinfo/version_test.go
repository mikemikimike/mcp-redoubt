package buildinfo_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/buildinfo"
)

func TestVersionDefault(t *testing.T) {
	t.Parallel()
	if buildinfo.Version != "0.1.0" {
		t.Fatalf("buildinfo.Version = %q, want 0.1.0", buildinfo.Version)
	}
}

func TestNoHardcodedVersionLiteralsInProxyOrUpstream(t *testing.T) {
	t.Parallel()

	root := moduleRoot(t)
	files := []string{
		filepath.Join(root, "internal", "transport", "proxy.go"),
		filepath.Join(root, "internal", "upstream", "upstream.go"),
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.Contains(string(data), `"0.1.0"`) {
			t.Fatalf("%s still contains hardcoded version literal \"0.1.0\"", path)
		}
		if !strings.Contains(string(data), "buildinfo.Version") {
			t.Fatalf("%s does not reference buildinfo.Version", path)
		}
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found from test file path")
		}
		dir = parent
	}
}
