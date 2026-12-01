package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Oscarbol09/mcp-redoubt/internal/buildinfo"
	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const defaultMaxPayloadBytes = 4 << 20 // 4 MiB

// GuardHandler is the transport-agnostic seam enforced on every MCP tools request.
type GuardHandler interface {
	ListTools(ctx context.Context, session envelope.SessionContext) ([]envelope.ToolDef, error)
	CallTool(ctx context.Context, req envelope.CallRequest) (*envelope.CallResult, error)
}

// Options configures the MCP proxy server edge.
type Options struct {
	Logger          *slog.Logger
	TransportType   envelope.TransportType
	MaxPayloadBytes int
}

// ProxyServer exposes an mcp.Server whose tools/list and tools/call operations flow through GuardHandler.
type ProxyServer struct {
	server *mcp.Server
	guard  GuardHandler
	opts   Options
}

// NewProxyServer constructs an MCP proxy server wired to guard via receiving middleware.
func NewProxyServer(guard GuardHandler, opts Options) *ProxyServer {
	if opts.MaxPayloadBytes <= 0 {
		opts.MaxPayloadBytes = defaultMaxPayloadBytes
	}
	if opts.TransportType == "" {
		opts.TransportType = envelope.TransportStdio
	}

	s := mcp.NewServer(&mcp.Implementation{
		Name:    "mcp-redoubt",
		Version: buildinfo.Version,
	}, &mcp.ServerOptions{
		Logger: opts.Logger,
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{ListChanged: true},
		},
	})

	p := &ProxyServer{
		server: s,
		guard:  guard,
		opts:   opts,
	}
	s.AddReceivingMiddleware(p.interceptMiddleware())
	return p
}

// Server returns the underlying SDK server for Streamable HTTP mounting or testing.
func (p *ProxyServer) Server() *mcp.Server {
	return p.server
}

// Run serves a single MCP transport (e.g., StdioTransport or InMemoryTransport).
func (p *ProxyServer) Run(ctx context.Context, t mcp.Transport) error {
	return p.server.Run(ctx, t)
}

// RunStdio serves MCP JSON-RPC traffic over standard input and output.
func (p *ProxyServer) RunStdio(ctx context.Context) error {
	return p.server.Run(ctx, &mcp.StdioTransport{})
}

func (p *ProxyServer) interceptMiddleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case "tools/list":
				return p.handleListTools(ctx, req)
			case "tools/call":
				return p.handleCallTool(ctx, req)
			default:
				return next(ctx, method, req)
			}
		}
	}
}

func (p *ProxyServer) handleListTools(ctx context.Context, req mcp.Request) (mcp.Result, error) {
	sessCtx := extractSessionContext(req, p.opts.TransportType)
	defs, err := p.guard.ListTools(ctx, sessCtx)
	if err != nil {
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInternalError,
			Message: fmt.Sprintf("mcp-redoubt tools/list blocked: %v", err),
		}
	}

	tools := make([]*mcp.Tool, 0, len(defs))
	for _, d := range defs {
		var schema any
		if len(d.InputSchema) > 0 {
			schema = d.InputSchema
		} else {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		t := &mcp.Tool{
			Name:        d.Name,
			Description: d.Description,
			InputSchema: schema,
		}
		if d.ReadOnly != nil || d.Destructive != nil {
			ann := &mcp.ToolAnnotations{}
			if d.ReadOnly != nil {
				ann.ReadOnlyHint = *d.ReadOnly
			}
			if d.Destructive != nil {
				v := *d.Destructive
				ann.DestructiveHint = &v
			}
			t.Annotations = ann
		}
		tools = append(tools, t)
	}

	return &mcp.ListToolsResult{Tools: tools}, nil
}

func (p *ProxyServer) handleCallTool(ctx context.Context, req mcp.Request) (mcp.Result, error) {
	rawParams, ok := req.GetParams().(*mcp.CallToolParamsRaw)
	if !ok || rawParams == nil {
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: "invalid tools/call parameters",
		}
	}

	if len(rawParams.Arguments) > p.opts.MaxPayloadBytes {
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInvalidParams,
			Message: fmt.Sprintf("%v: %d bytes > limit %d", envelope.ErrPayloadTooLarge, len(rawParams.Arguments), p.opts.MaxPayloadBytes),
		}
	}

	callReq := envelope.CallRequest{
		TraceID:   newTraceID(),
		Session:   extractSessionContext(req, p.opts.TransportType),
		ToolName:  rawParams.Name,
		Arguments: rawParams.Arguments,
	}

	res, err := p.guard.CallTool(ctx, callReq)
	if err != nil {
		if isGuardBlock(err) {
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{
					&mcp.TextContent{Text: fmt.Sprintf("mcp-redoubt blocked call: %v", err)},
				},
			}, nil
		}
		if errors.Is(err, envelope.ErrPayloadTooLarge) {
			return nil, &jsonrpc.Error{
				Code:    jsonrpc.CodeInvalidParams,
				Message: err.Error(),
			}
		}
		return nil, &jsonrpc.Error{
			Code:    jsonrpc.CodeInternalError,
			Message: err.Error(),
		}
	}

	raw, err := json.Marshal(res)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tool result", envelope.ErrUpstreamFailure)
	}
	var result mcp.CallToolResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("%w: invalid MCP content", envelope.ErrUpstreamFailure)
	}
	return &result, nil
}

func isGuardBlock(err error) bool {
	return errors.Is(err, envelope.ErrPolicyDenied) ||
		errors.Is(err, envelope.ErrToolBlocked) ||
		errors.Is(err, envelope.ErrSchemaDrift) ||
		errors.Is(err, envelope.ErrRateLimited) ||
		errors.Is(err, envelope.ErrDuplicateCall)
}

func extractSessionContext(req mcp.Request, transportType envelope.TransportType) envelope.SessionContext {
	sc := envelope.SessionContext{
		Transport: transportType,
	}
	if req == nil {
		return sc
	}
	if sess := req.GetSession(); sess != nil {
		sc.SessionID = sess.ID()
		if ss, ok := sess.(*mcp.ServerSession); ok {
			if init := ss.InitializeParams(); init != nil && init.ClientInfo != nil {
				sc.ClientName = init.ClientInfo.Name
				sc.ClientVersion = init.ClientInfo.Version
			}
		}
	}
	if sc.SessionID == "" {
		sc.SessionID = string(transportType) + "-default"
	}
	if extra := req.GetExtra(); extra != nil {
		if extra.Header != nil {
			sc.Origin = extra.Header.Get("Origin")
		}
		if extra.TokenInfo != nil && extra.TokenInfo.UserID != "" {
			sc.Principal = extra.TokenInfo.UserID
		}
	}
	return sc
}

func newTraceID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "trace-fallback"
	}
	return hex.EncodeToString(b[:])
}
