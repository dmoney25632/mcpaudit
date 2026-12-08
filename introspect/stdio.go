package introspect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// stdioClient speaks MCP over a local subprocess: newline-delimited JSON-RPC on
// the child's stdin/stdout. Used to scan/attest servers that run as a command
// (e.g. `npx some-mcp-server`). The web UI never uses this transport.
type stdioClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader

	mu      sync.Mutex
	nextID  int
	pending map[int]chan rpcResponse

	info  ServerInfo
	proto string
	caps  map[string]any

	closeOnce sync.Once
}

func newStdioClient(ctx context.Context, spec Spec) (*stdioClient, error) {
	fields := strings.Fields(spec.Endpoint)
	if len(fields) == 0 {
		return nil, fmt.Errorf("stdio endpoint must be a command line")
	}
	cmd := exec.Command(fields[0], fields[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %q: %w", fields[0], err)
	}
	c := &stdioClient{
		cmd:     cmd,
		stdin:   stdin,
		stdout:  bufio.NewReaderSize(stdout, 1<<20),
		pending: map[int]chan rpcResponse{},
	}
	go c.readLoop()
	if err := c.initialize(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *stdioClient) readLoop() {
	for {
		line, err := c.stdout.ReadBytes('\n')
		if len(line) > 0 {
			var r rpcResponse
			if json.Unmarshal(line, &r) == nil && r.ID != 0 {
				c.mu.Lock()
				ch := c.pending[r.ID]
				delete(c.pending, r.ID)
				c.mu.Unlock()
				if ch != nil {
					ch <- r
				}
			}
		}
		if err != nil {
			c.mu.Lock()
			for id, ch := range c.pending {
				close(ch)
				delete(c.pending, id)
			}
			c.mu.Unlock()
			return
		}
	}
}

func (c *stdioClient) initialize(ctx context.Context) error {
	raw, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcpaudit", "version": "0.1.0"},
	})
	if err != nil {
		return err
	}
	var ir initializeResult
	if err := json.Unmarshal(raw, &ir); err == nil {
		c.info = ir.ServerInfo
		c.proto = ir.ProtocolVersion
		c.caps = ir.Capabilities
	}
	return c.notify("notifications/initialized")
}

func (c *stdioClient) Info() (ServerInfo, string, map[string]any) { return c.info, c.proto, c.caps }

func (c *stdioClient) ListTools(ctx context.Context) ([]Tool, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	return decodeTools(raw)
}

func (c *stdioClient) ListResources(ctx context.Context) ([]Resource, error) {
	raw, err := c.call(ctx, "resources/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Resources []Resource `json:"resources"`
	}
	_ = json.Unmarshal(raw, &res)
	return res.Resources, nil
}

func (c *stdioClient) ListPrompts(ctx context.Context) ([]Prompt, error) {
	raw, err := c.call(ctx, "prompts/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Prompts []Prompt `json:"prompts"`
	}
	_ = json.Unmarshal(raw, &res)
	return res.Prompts, nil
}

func (c *stdioClient) CallTool(ctx context.Context, name string, args any) (CallToolResult, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return CallToolResult{}, err
	}
	var res CallToolResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return CallToolResult{}, fmt.Errorf("bad tools/call result: %w", err)
	}
	return res, nil
}

func (c *stdioClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan rpcResponse, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.write(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}); err != nil {
		return nil, err
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r, ok := <-ch:
		if !ok {
			return nil, fmt.Errorf("server closed before replying to %s", method)
		}
		if r.Error != nil {
			return nil, r.Error
		}
		return r.Result, nil
	case <-time.After(60 * time.Second):
		return nil, fmt.Errorf("timeout waiting for %s", method)
	}
}

func (c *stdioClient) notify(method string) error {
	return c.write(rpcRequest{JSONRPC: "2.0", Method: method, Params: map[string]any{}})
}

func (c *stdioClient) write(req rpcRequest) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.stdin.Write(data)
	return err
}

func (c *stdioClient) Close() error {
	c.closeOnce.Do(func() {
		_ = c.stdin.Close()
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
			_, _ = c.cmd.Process.Wait()
		}
	})
	return nil
}
