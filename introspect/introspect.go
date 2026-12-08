// Package introspect connects to an MCP server over a supported transport and
// returns a normalized Manifest: the server's identity, capabilities, and the
// full set of tools (name, description, input schema), resources, and prompts it
// advertises. It is the read side that scan, attest, and guard all build on.
package introspect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Transport identifies how to reach a server.
type Transport string

const (
	TransportHTTP  Transport = "http"  // MCP Streamable HTTP (JSON-RPC over POST)
	TransportStdio Transport = "stdio" // local subprocess, newline-delimited JSON-RPC
)

// Spec says how to reach one server.
type Spec struct {
	Transport Transport
	// Endpoint is the URL (http) or the command line (stdio, shell-split).
	Endpoint string
	// Headers are sent on every HTTP request (Authorization, X-API-Key, …).
	Headers map[string]string
	// Insecure skips TLS verification (http only). Reported as a finding.
	Insecure bool
}

// Tool is one advertised capability, normalized.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

// Resource and Prompt are advertised secondary surfaces (best-effort).
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mimeType,omitempty"`
}
type Prompt struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// ServerInfo is the server's self-reported identity.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Manifest is the normalized snapshot the rest of the system reasons about.
type Manifest struct {
	Server          ServerInfo     `json:"server"`
	Transport       Transport      `json:"transport"`
	Endpoint        string         `json:"endpoint"`
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities,omitempty"`
	Tools           []Tool         `json:"tools"`
	Resources       []Resource     `json:"resources,omitempty"`
	Prompts         []Prompt       `json:"prompts,omitempty"`
	Insecure        bool           `json:"insecure,omitempty"`
	FetchedAt       time.Time      `json:"fetched_at"`
}

// CallToolResult is the shape of a tools/call response the guard forwards.
type CallToolResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError"`
}
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Text concatenates the text content blocks.
func (r CallToolResult) Text() string {
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// Client is the transport-agnostic surface used by scan and guard.
type Client interface {
	ListTools(ctx context.Context) ([]Tool, error)
	ListResources(ctx context.Context) ([]Resource, error)
	ListPrompts(ctx context.Context) ([]Prompt, error)
	CallTool(ctx context.Context, name string, args any) (CallToolResult, error)
	Info() (ServerInfo, string, map[string]any) // name/version, protocol, capabilities
	Close() error
}

// Connect dials a server per spec and completes the MCP initialize handshake.
func Connect(ctx context.Context, spec Spec) (Client, error) {
	switch spec.Transport {
	case TransportHTTP, "":
		return newHTTPClient(ctx, spec)
	case TransportStdio:
		return newStdioClient(ctx, spec)
	default:
		return nil, fmt.Errorf("unknown transport %q", spec.Transport)
	}
}

// Fetch connects, pulls everything, and returns a normalized Manifest. Resources
// and prompts are best-effort: a server that does not support them is not an error.
func Fetch(ctx context.Context, spec Spec) (*Manifest, error) {
	cl, err := Connect(ctx, spec)
	if err != nil {
		return nil, err
	}
	defer cl.Close()

	tools, err := cl.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("tools/list: %w", err)
	}
	resources, _ := cl.ListResources(ctx)
	prompts, _ := cl.ListPrompts(ctx)
	name, proto, caps := cl.Info()

	if spec.Transport == "" {
		spec.Transport = TransportHTTP
	}
	return &Manifest{
		Server:          name,
		Transport:       spec.Transport,
		Endpoint:        spec.Endpoint,
		ProtocolVersion: proto,
		Capabilities:    caps,
		Tools:           tools,
		Resources:       resources,
		Prompts:         prompts,
		Insecure:        spec.Insecure,
		FetchedAt:       time.Now().UTC(),
	}, nil
}

// --- shared JSON-RPC framing ---

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

const protocolVersion = "2025-06-18"

type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      ServerInfo     `json:"serverInfo"`
}

func decodeTools(raw json.RawMessage) ([]Tool, error) {
	var res struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]Tool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		var t struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		}
		if err := json.Unmarshal(rt, &t); err != nil {
			return nil, err
		}
		out = append(out, Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema, Raw: rt})
	}
	return out, nil
}
