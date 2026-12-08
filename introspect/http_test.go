package introspect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeMCP is a minimal MCP Streamable HTTP server for tests. When sse is true it
// answers id-bearing calls as a text/event-stream.
func fakeMCP(tools []map[string]any, sse bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     *int            `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil { // notification
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake", "version": "9"},
			}
		case "tools/list":
			result = map[string]any{"tools": tools}
		case "tools/call":
			var p struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &p)
			result = map[string]any{"content": []map[string]any{{"type": "text", "text": "called " + p.Name}}, "isError": false}
		default:
			result = map[string]any{}
		}
		env := map[string]any{"jsonrpc": "2.0", "id": *req.ID, "result": result}
		if sse {
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(env)
			fmt.Fprintf(w, "data: %s\n\n", b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(env)
	}
}

var sampleTools = []map[string]any{
	{"name": "alpha", "description": "first", "inputSchema": map[string]any{"type": "object"}},
	{"name": "beta", "description": "second", "inputSchema": map[string]any{"type": "object"}},
}

func TestFetchHTTPJSON(t *testing.T) {
	ts := httptest.NewServer(fakeMCP(sampleTools, false))
	defer ts.Close()

	m, err := Fetch(context.Background(), Spec{Transport: TransportHTTP, Endpoint: ts.URL})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if m.Server.Name != "fake" || m.Server.Version != "9" {
		t.Errorf("server info = %+v", m.Server)
	}
	if len(m.Tools) != 2 || m.Tools[0].Name != "alpha" || m.Tools[1].Name != "beta" {
		t.Fatalf("tools = %+v", m.Tools)
	}
}

func TestFetchHTTPSSE(t *testing.T) {
	ts := httptest.NewServer(fakeMCP(sampleTools, true))
	defer ts.Close()

	m, err := Fetch(context.Background(), Spec{Transport: TransportHTTP, Endpoint: ts.URL})
	if err != nil {
		t.Fatalf("Fetch over SSE: %v", err)
	}
	if len(m.Tools) != 2 {
		t.Fatalf("tools over SSE = %+v", m.Tools)
	}
}

func TestCallToolHTTP(t *testing.T) {
	ts := httptest.NewServer(fakeMCP(sampleTools, false))
	defer ts.Close()

	cl, err := Connect(context.Background(), Spec{Transport: TransportHTTP, Endpoint: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	res, err := cl.CallTool(context.Background(), "alpha", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text() != "called alpha" {
		t.Errorf("tool result = %q", res.Text())
	}
}
