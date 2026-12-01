package upstream_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	for _, arg := range os.Args[1:] {
		if arg == "--mcp-redoubt-env-helper" {
			server := mcp.NewServer(&mcp.Implementation{Name: "env-helper", Version: "1"}, nil)
			server.AddTool(&mcp.Tool{Name: "environment", InputSchema: json.RawMessage(`{"type":"object"}`)}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				raw, err := json.Marshal(os.Environ())
				if err != nil {
					return nil, err
				}
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
			})
			if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
				os.Exit(2)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func TestConnectCommand_IsolatesRealChildEnvironment(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Setenv("REDOUBT_BEARER_TOKEN", "parent-bearer-sentinel")
	t.Setenv("OPENAI_API_KEY", "parent-provider-sentinel")
	t.Setenv("UNRELATED_HOST_SECRET", "parent-secret-sentinel")
	t.Setenv("EXPLICIT_TOKEN", "parent-explicit-sentinel")
	t.Setenv("LC_ALL", "C.UTF-8")
	for _, inject := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "explicit"}[inject], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			var env map[string]string
			if inject {
				env = map[string]string{"EXPLICIT_TOKEN": "explicit-child-token", "LC_ALL": "C"}
			}
			client, err := upstream.ConnectCommand(ctx, upstream.CommandSpec{Binary: exe, Args: []string{"--mcp-redoubt-env-helper"}, Env: env, AllowedBinaries: []string{exe}}, upstream.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := client.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}()
			result, err := client.CallTool(ctx, "environment", json.RawMessage(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Content) != 1 {
				t.Fatalf("unexpected environment response: %+v", result)
			}
			var entries []string
			if err := json.Unmarshal([]byte(result.Content[0].Text), &entries); err != nil {
				t.Fatal(err)
			}
			values := make(map[string]string)
			for _, entry := range entries {
				key, value, ok := strings.Cut(entry, "=")
				if !ok {
					t.Fatalf("invalid child environment entry")
				}
				if runtime.GOOS == "windows" {
					key = strings.ToUpper(key)
				}
				if _, exists := values[key]; exists {
					t.Errorf("duplicate child variable %s", key)
				}
				values[key] = value
			}
			for _, name := range []string{"REDOUBT_BEARER_TOKEN", "OPENAI_API_KEY", "UNRELATED_HOST_SECRET"} {
				if _, exists := values[name]; exists {
					t.Errorf("parent variable %s leaked", name)
				}
			}
			if inject {
				if values["EXPLICIT_TOKEN"] != "explicit-child-token" || values["LC_ALL"] != "C" {
					t.Error("explicit environment not applied")
				}
			} else if _, exists := values["EXPLICIT_TOKEN"]; exists {
				t.Error("non-explicit credential inherited")
			}
			pathKey := "PATH"
			if values[pathKey] != os.Getenv(pathKey) {
				t.Error("safe executable search path not inherited")
			}
			if runtime.GOOS == "windows" && values["SYSTEMROOT"] == "" {
				t.Error("Windows system environment missing")
			}
		})
	}
}

func TestValidateCommand_RejectsDangerousEnvironment(t *testing.T) {
	for _, key := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "NODE_OPTIONS", "NODE_PATH", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PATH", "Path", "BASH_ENV", "ENV", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "DOTNET_STARTUP_HOOKS", "COMSPEC", "SYSTEMROOT", "", "BAD=KEY"} {
		err := upstream.ValidateCommand(upstream.CommandSpec{Binary: "my-mcp-server", Env: map[string]string{key: "synthetic-value"}})
		if !errors.Is(err, envelope.ErrInvalidCommand) {
			t.Errorf("key %q accepted: %v", key, err)
		}
	}
	if err := upstream.ValidateCommand(upstream.CommandSpec{Binary: "my-mcp-server", Env: map[string]string{"TOKEN": "bad\x00value"}}); !errors.Is(err, envelope.ErrInvalidCommand) {
		t.Errorf("NUL value accepted: %v", err)
	}
	err := upstream.ValidateCommand(upstream.CommandSpec{Binary: "my-mcp-server", Env: map[string]string{"TOKEN": "one", "token": "two"}})
	if runtime.GOOS == "windows" && !errors.Is(err, envelope.ErrInvalidCommand) {
		t.Errorf("case-ambiguous injected keys accepted: %v", err)
	}
	if runtime.GOOS != "windows" && err != nil {
		t.Errorf("case-distinct environment keys rejected: %v", err)
	}
}

func TestValidateCommand_PathQualifiedAllowlist(t *testing.T) {
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executableInfo, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	name := "tool"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	var paths []string
	for _, sub := range []string{"approved", "untrusted"} {
		folder := filepath.Join(dir, sub)
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte("executable-identity-fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		// LookPath needs executable permissions on Unix; mirror this test binary.
		if err := os.Chmod(path, executableInfo.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	approved, untrusted := paths[0], paths[1]
	for _, binary := range []string{approved, filepath.Join(filepath.Dir(approved), "..", "approved", name)} {
		if err := upstream.ValidateCommand(upstream.CommandSpec{Binary: binary, AllowedBinaries: []string{approved}}); err != nil {
			t.Errorf("approved path rejected: %v", err)
		}
	}
	if err := upstream.ValidateCommand(upstream.CommandSpec{Binary: untrusted, AllowedBinaries: []string{approved}}); !errors.Is(err, envelope.ErrInvalidCommand) {
		t.Errorf("same-basename bypass accepted: %v", err)
	}
	t.Setenv("PATH", filepath.Dir(untrusted))
	if err := upstream.ValidateCommand(upstream.CommandSpec{Binary: name, AllowedBinaries: []string{approved}}); !errors.Is(err, envelope.ErrInvalidCommand) {
		t.Errorf("PATH lookup bypass accepted: %v", err)
	}
	t.Setenv("PATH", filepath.Dir(approved))
	if err := upstream.ValidateCommand(upstream.CommandSpec{Binary: name, AllowedBinaries: []string{approved}}); err != nil {
		t.Errorf("approved PATH result rejected: %v", err)
	}
	if err := upstream.ValidateCommand(upstream.CommandSpec{Binary: untrusted, AllowedBinaries: []string{name}}); err != nil {
		t.Errorf("explicit basename policy changed: %v", err)
	}
}

func TestConnectCommand_RejectsDangerousEnvironmentBeforeLaunch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	client, err := upstream.ConnectCommand(ctx, upstream.CommandSpec{Binary: exe, Args: []string{"--mcp-redoubt-env-helper"}, Env: map[string]string{"NODE_OPTIONS": "--synthetic-option"}}, upstream.Options{})
	if client != nil {
		_ = client.Close()
	}
	if !errors.Is(err, envelope.ErrInvalidCommand) {
		t.Errorf("launch returned %v, want invalid command", err)
	}
}
