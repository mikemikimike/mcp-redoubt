package upstream

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var forbiddenShellBinaries = map[string]struct{}{
	"sh":             {},
	"bash":           {},
	"zsh":            {},
	"dash":           {},
	"ash":            {},
	"ksh":            {},
	"fish":           {},
	"cmd":            {},
	"cmd.exe":        {},
	"powershell":     {},
	"powershell.exe": {},
	"pwsh":           {},
	"pwsh.exe":       {},
}

// CommandSpec describes a stdio subprocess MCP server to launch.
type CommandSpec struct {
	Binary          string
	Args            []string
	Env             map[string]string
	AllowedBinaries []string
}

// Options configures an upstream SDK client connection.
type Options struct {
	Logger         *slog.Logger
	OnToolsChanged func()
}

// Client defines the minimal contract between the proxy/guard and a downstream MCP server.
type Client interface {
	ListTools(ctx context.Context) ([]envelope.ToolDef, error)
	CallTool(ctx context.Context, name string, args json.RawMessage) (*envelope.CallResult, error)
	Close() error
}

// ValidateCommand rejects empty commands, shell wrappers, and binaries outside an allowlist.
func ValidateCommand(spec CommandSpec) error {
	trimmed := strings.TrimSpace(spec.Binary)
	if trimmed == "" {
		return fmt.Errorf("%w: empty binary", envelope.ErrInvalidCommand)
	}

	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	base := strings.ToLower(filepath.Base(normalized))
	if _, forbidden := forbiddenShellBinaries[base]; forbidden {
		return fmt.Errorf("%w: shell wrapper %q is not permitted", envelope.ErrInvalidCommand, base)
	}

	if len(spec.AllowedBinaries) > 0 {
		allowed := false
		for _, candidate := range spec.AllowedBinaries {
			candNorm := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(candidate), "\\", "/")))
			if trimmed == candidate || base == candNorm {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: binary %q is not in allowlist", envelope.ErrInvalidCommand, spec.Binary)
		}
	}

	return nil
}

// SDKClient adapts modelcontextprotocol/go-sdk ClientSession to upstream.Client.
type SDKClient struct {
	session              *mcp.ClientSession
	closeIdleConnections func()
}

// ConnectCommand validates spec, launches the subprocess without a shell, and connects over stdio.
func ConnectCommand(ctx context.Context, spec CommandSpec, opts Options) (*SDKClient, error) {
	if err := ValidateCommand(spec); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, spec.Binary, spec.Args...)
	if len(spec.Env) > 0 {
		env := os.Environ()
		for k, v := range spec.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}

	transport := &mcp.CommandTransport{
		Command:           cmd,
		TerminateDuration: 5 * time.Second,
	}
	return ConnectTransport(ctx, transport, opts)
}

// ConnectTransport connects to an upstream MCP server over any go-sdk Transport.
func ConnectTransport(ctx context.Context, t mcp.Transport, opts Options) (*SDKClient, error) {
	clientOpts := &mcp.ClientOptions{
		Logger:       opts.Logger,
		Capabilities: &mcp.ClientCapabilities{},
	}
	if opts.OnToolsChanged != nil {
		cb := opts.OnToolsChanged
		clientOpts.ToolListChangedHandler = func(context.Context, *mcp.ToolListChangedRequest) {
			cb()
		}
	}

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "mcp-redoubt-upstream",
		Version: "0.1.0",
	}, clientOpts)

	session, err := client.Connect(ctx, t, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: connect: %v", envelope.ErrUpstreamFailure, err)
	}
	return &SDKClient{session: session}, nil
}

// ListTools fetches all upstream tool definitions using SDK pagination.
func (c *SDKClient) ListTools(ctx context.Context) ([]envelope.ToolDef, error) {
	var out []envelope.ToolDef
	for tool, err := range c.session.Tools(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("%w: list tools: %v", envelope.ErrUpstreamFailure, err)
		}
		rawSchema, err := json.Marshal(tool.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("%w: marshal schema for %q: %v", envelope.ErrUpstreamFailure, tool.Name, err)
		}
		def := envelope.ToolDef{
			Name:        tool.Name,
			Description: tool.Description,
			InputSchema: rawSchema,
		}
		if tool.Annotations != nil {
			ro := tool.Annotations.ReadOnlyHint
			def.ReadOnly = &ro
			if tool.Annotations.DestructiveHint != nil {
				d := *tool.Annotations.DestructiveHint
				def.Destructive = &d
			}
		}
		out = append(out, def)
	}
	return out, nil
}

// CallTool forwards a tool execution to the upstream MCP session.
func (c *SDKClient) CallTool(ctx context.Context, name string, args json.RawMessage) (*envelope.CallResult, error) {
	var parsedArgs any
	if len(args) > 0 {
		parsedArgs = args
	} else {
		parsedArgs = json.RawMessage(`{}`)
	}

	res, err := c.session.CallTool(ctx, &mcp.CallToolParams{
		Name:      name,
		Arguments: parsedArgs,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: call tool %q: %v", envelope.ErrUpstreamFailure, name, err)
	}

	out := &envelope.CallResult{
		IsError: res.IsError,
		Content: make([]envelope.ContentBlock, 0, len(res.Content)),
	}
	for _, item := range res.Content {
		if tc, ok := item.(*mcp.TextContent); ok {
			out.Content = append(out.Content, envelope.ContentBlock{
				Type: "text",
				Text: tc.Text,
			})
		} else {
			b, err := json.Marshal(item)
			if err != nil {
				out.Content = append(out.Content, envelope.ContentBlock{Type: "text", Text: "[unserializable content]"})
				continue
			}
			out.Content = append(out.Content, envelope.ContentBlock{
				Type: "json",
				Text: string(b),
			})
		}
	}
	return out, nil
}

// Close closes the underlying MCP client session cleanly.
func (c *SDKClient) Close() error {
	if c.closeIdleConnections != nil {
		defer c.closeIdleConnections()
	}
	if c.session == nil {
		return nil
	}
	return c.session.Close()
}
