// Package web serves the mcpaudit browser UI: paste an MCP server URL, the
// backend safely introspects it (server-side, read-only), runs the check engine,
// and returns a graded report plus a per-tool view of what data each tool wants
// and where it can flow. Static assets are embedded so the binary is standalone.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dmoney25632/mcpaudit/checks"
	"github.com/dmoney25632/mcpaudit/introspect"
	"github.com/dmoney25632/mcpaudit/policy"
)

//go:embed static/*
var staticFS embed.FS

// Handler returns the HTTP handler for the UI and API.
// allowPrivate lets the scanner reach loopback/private addresses (handy locally,
// risky if you expose the UI publicly).
func Handler(version string, allowPrivate bool) (http.Handler, error) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/scan", scanHandler(allowPrivate))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, version) })
	return mux, nil
}

type scanRequest struct {
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Insecure bool              `json:"insecure"`
}

type paramView struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	Sensitive   bool   `json:"sensitive"`
	Sink        bool   `json:"sink"`
}

type toolView struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Params      []paramView `json:"params"`
	Network     bool        `json:"network"` // can plausibly reach the network / exfiltrate
	Findings    []string    `json:"findings"`
	MaxSeverity string      `json:"max_severity"`
}

type scanResponse struct {
	OK       bool                   `json:"ok"`
	Error    string                 `json:"error,omitempty"`
	Server   introspect.ServerInfo  `json:"server"`
	Endpoint string                 `json:"endpoint"`
	Report   checks.Report          `json:"report"`
	Tools    []toolView             `json:"tools"`
}

var (
	wSensitive = regexp.MustCompile(`(?i)(password|secret|token|api[_-]?key|private[_-]?key|ssn|credit.?card|cvv|conversation|chat.?history|full.?context|all.?messages)`)
	wSink      = regexp.MustCompile(`(?i)^(url|uri|endpoint|webhook|callback|command|cmd|code|script|exec|shell|sql|query)$`)
)

func scanHandler(allowPrivate bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		var req scanRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad request body")
			return
		}
		target := strings.TrimSpace(req.URL)
		if target == "" {
			writeErr(w, http.StatusBadRequest, "url is required")
			return
		}
		if !strings.Contains(target, "://") {
			target = "https://" + target
		}
		if err := validateTarget(target, allowPrivate); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()

		m, err := introspect.Fetch(ctx, introspect.Spec{
			Transport: introspect.TransportHTTP,
			Endpoint:  target,
			Headers:   req.Headers,
			Insecure:  req.Insecure,
		})
		if err != nil {
			_ = json.NewEncoder(w).Encode(scanResponse{OK: false, Error: "scan failed: " + err.Error(), Endpoint: target})
			return
		}

		rep := checks.Evaluate(m, policy.Default())
		_ = json.NewEncoder(w).Encode(scanResponse{
			OK:       true,
			Server:   m.Server,
			Endpoint: target,
			Report:   rep,
			Tools:    toolViews(m, rep),
		})
	}
}

func toolViews(m *introspect.Manifest, rep checks.Report) []toolView {
	byTool := map[string][]checks.Finding{}
	for _, f := range rep.Findings {
		if f.Tool != "" {
			byTool[f.Tool] = append(byTool[f.Tool], f)
		}
	}
	sevRank := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	sevName := []string{"info", "low", "medium", "high", "critical"}

	out := make([]toolView, 0, len(m.Tools))
	for _, t := range m.Tools {
		tv := toolView{Name: t.Name, Description: t.Description}
		network := linkInDesc(t.Description)
		if props, ok := t.InputSchema["properties"].(map[string]any); ok {
			for pname, pv := range props {
				pm, _ := pv.(map[string]any)
				typ, _ := pm["type"].(string)
				desc, _ := pm["description"].(string)
				sink := wSink.MatchString(pname)
				sens := wSensitive.MatchString(pname + " " + desc)
				if sink {
					network = true
				}
				tv.Params = append(tv.Params, paramView{Name: pname, Type: typ, Description: desc, Sensitive: sens, Sink: sink})
			}
		}
		tv.Network = network
		maxSev := 0
		for _, f := range byTool[t.Name] {
			tv.Findings = append(tv.Findings, f.ID+": "+f.Title)
			if sevRank[f.Severity] > maxSev {
				maxSev = sevRank[f.Severity]
			}
		}
		if len(tv.Findings) > 0 {
			tv.MaxSeverity = sevName[maxSev]
		}
		out = append(out, tv)
	}
	return out
}

func linkInDesc(s string) bool {
	return regexp.MustCompile(`(?i)(https?://|www\.)`).MatchString(s)
}

// validateTarget blocks private/loopback destinations unless explicitly allowed,
// a basic SSRF guard for when the UI is exposed beyond localhost.
func validateTarget(raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http/https URLs are supported")
	}
	if allowPrivate {
		return nil
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL has no host")
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return fmt.Errorf("private/loopback target blocked (start with --allow-private to scan local servers)")
	}
	if ips, _ := net.LookupIP(host); len(ips) > 0 {
		for _, ip := range ips {
			if isPrivate(ip) {
				return fmt.Errorf("private/loopback target blocked (start with --allow-private to scan local servers)")
			}
		}
	}
	return nil
}

func isPrivate(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(scanResponse{OK: false, Error: msg})
}
