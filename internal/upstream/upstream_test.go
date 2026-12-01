package upstream_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/testutil/testmcp"
	"github.com/Oscarbol09/mcp-redoubt/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/goleak"
)

func TestValidateCommand_RejectsShellAndEmptyCommands(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		spec    upstream.CommandSpec
		wantErr error
	}{
		{
			name:    "empty binary rejected",
			spec:    upstream.CommandSpec{Binary: "   "},
			wantErr: envelope.ErrInvalidCommand,
		},
		{
			name:    "sh shell wrapper rejected",
			spec:    upstream.CommandSpec{Binary: "/bin/sh", Args: []string{"-c", "echo hi"}},
			wantErr: envelope.ErrInvalidCommand,
		},
		{
			name:    "cmd.exe shell wrapper rejected",
			spec:    upstream.CommandSpec{Binary: `C:\Windows\System32\cmd.exe`, Args: []string{"/c", "dir"}},
			wantErr: envelope.ErrInvalidCommand,
		},
		{
			name:    "powershell wrapper rejected",
			spec:    upstream.CommandSpec{Binary: "powershell.exe", Args: []string{"-Command", "ls"}},
			wantErr: envelope.ErrInvalidCommand,
		},
		{
			name:    "binary not in explicit allowlist rejected",
			spec:    upstream.CommandSpec{Binary: "python3", AllowedBinaries: []string{"node", "npx"}},
			wantErr: envelope.ErrInvalidCommand,
		},
		{
			name:    "valid allowlisted binary accepted",
			spec:    upstream.CommandSpec{Binary: "my-mcp-server", Args: []string{"--stdio"}, AllowedBinaries: []string{"my-mcp-server"}},
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := upstream.ValidateCommand(tc.spec)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateCommand() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateCommand() unexpected error: %v", err)
			}
		})
	}
}

func TestSDKClient_ListAndCallOverInMemoryTransport(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	h := testmcp.New()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- h.Server.Run(ctx, serverTransport)
	}()

	var listChangedCount int
	client, err := upstream.ConnectTransport(ctx, clientTransport, upstream.Options{
		OnToolsChanged: func() {
			listChangedCount++
		},
	})
	if err != nil {
		t.Fatalf("ConnectTransport() error: %v", err)
	}
	defer func() {
		_ = client.Close()
		cancel()
		if rerr := <-serverErr; rerr != nil && !errors.Is(rerr, context.Canceled) && !errors.Is(rerr, mcp.ErrConnectionClosed) {
			t.Errorf("server exit error: %v", rerr)
		}
	}()

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools() error: %v", err)
	}
	if len(tools) != 4 {
		t.Fatalf("ListTools() len = %d, want 4", len(tools))
	}

	res, err := client.CallTool(ctx, "echo", json.RawMessage(`{"message":"redoubt"}`))
	if err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}
	if res.IsError || len(res.Content) == 0 || string(res.Content[0]) != `{"type":"text","text":"echo: redoubt"}` {
		t.Fatalf("unexpected CallTool result: %+v", res)
	}
}
