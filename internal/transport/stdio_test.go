package transport_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/testutil/testmcp"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMain(m *testing.M) {
	if os.Getenv("MCP_REDOUBT_TEST_STDIO_SERVER") == "1" {
		h := testmcp.New()
		if err := h.Server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestCommandTransport_RealStdioSubprocessRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error: %v", err)
	}

	client, err := upstream.ConnectCommand(ctx, upstream.CommandSpec{
		Binary: exe,
		Args:   []string{"-test.run=^$"},
		Env:    map[string]string{"MCP_REDOUBT_TEST_STDIO_SERVER": "1"},
	}, upstream.Options{})
	if err != nil {
		t.Fatalf("ConnectCommand() error: %v", err)
	}
	defer func() {
		if cerr := client.Close(); cerr != nil {
			t.Errorf("client.Close() error: %v", cerr)
		}
	}()

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools() error: %v", err)
	}
	if len(tools) != 4 {
		t.Fatalf("ListTools() len = %d, want 4", len(tools))
	}

	res, err := client.CallTool(ctx, "echo", json.RawMessage(`{"message":"stdio-ok"}`))
	if err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}
	if len(res.Content) == 0 || string(res.Content[0]) != `{"type":"text","text":"echo: stdio-ok"}` {
		t.Fatalf("unexpected stdio CallTool result: %+v", res)
	}
}
