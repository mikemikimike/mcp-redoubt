package envelope

import (
	"encoding/json"
	"errors"
)

// TransportType identifies how a client connected to the proxy.
type TransportType string

const (
	TransportStdio          TransportType = "stdio"
	TransportStreamableHTTP TransportType = "streamable-http"
	TransportInMemory       TransportType = "in-memory"
)

// Sentinel errors returned across guard and transport boundaries.
var (
	ErrToolBlocked     = errors.New("tool execution blocked")
	ErrSchemaDrift     = errors.New("tool schema drift detected")
	ErrPolicyDenied    = errors.New("denied by fail-closed policy")
	ErrRateLimited     = errors.New("session rate limit exceeded")
	ErrDuplicateCall   = errors.New("duplicate tool call suppressed")
	ErrPayloadTooLarge = errors.New("payload exceeds configured byte limit")
	ErrUpstreamFailure = errors.New("upstream MCP server error")
	ErrInvalidCommand  = errors.New("invalid upstream command specification")
)

// SessionContext captures authenticated caller metadata normalized across transports.
type SessionContext struct {
	SessionID     string
	Principal     string
	ClientName    string
	ClientVersion string
	Origin        string
	Transport     TransportType
}

// ToolDef is the canonical representation of an upstream MCP tool definition.
type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
	ReadOnly    *bool           `json:"readOnlyHint,omitempty"`
	Destructive *bool           `json:"destructiveHint,omitempty"`
}

// CallRequest represents a normalized tools/call invocation entering the guard engine.
type CallRequest struct {
	TraceID   string
	Session   SessionContext
	ToolName  string
	Arguments json.RawMessage
}

// ContentBlock retains an MCP content object's wire fields without coupling the
// guard or its replay store to SDK types.
type ContentBlock = json.RawMessage

// CallResult represents a normalized tools/call outcome.
type CallResult struct {
	Content           []ContentBlock  `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	Meta              json.RawMessage `json:"_meta,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
}
