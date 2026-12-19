package app_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/app"
	"github.com/Oscarbol09/mcp-redoubt/internal/buildinfo"
)

func TestVersionSharesBuildinfoDefault(t *testing.T) {
	t.Parallel()

	if app.Version == "" {
		t.Fatal("app.Version must not be empty")
	}
	if app.Version != buildinfo.Version {
		t.Fatalf("app.Version (%q) and buildinfo.Version (%q) must stay in sync", app.Version, buildinfo.Version)
	}
}

func TestVersionLdflagsInjection(t *testing.T) {
	// Builds a fresh binary; skip under -short to keep unit runs fast.
	if testing.Short() {
		t.Skip("skipping ldflags build check under -short")
	}

	root := moduleRoot(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "mcp-redoubt")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	const injected = "1.2.3"
	ldflags := "-X github.com/Oscarbol09/mcp-redoubt/internal/app.Version=" + injected
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", bin, "./cmd/mcp-redoubt")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build with ldflags failed: %v\n%s", err, out)
	}

	run := exec.Command(bin, "version")
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("mcp-redoubt version failed: %v\n%s", err, out)
	}
	got := string(out)
	want := "mcp-redoubt " + injected
	if !strings.Contains(got, want) {
		t.Fatalf("version output %q does not contain injected %q", got, want)
	}
	if strings.Contains(got, "0.1.0") {
		t.Fatalf("version output still contains default 0.1.0 after -X injection: %q", got)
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
