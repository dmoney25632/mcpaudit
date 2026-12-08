// Command mcpaudit scans, guards, and verifies MCP servers.
//
//	mcpaudit scan    <endpoint>   audit a server's tools and grade it
//	mcpaudit diff    <endpoint>   detect drift vs a pinned attestation
//	mcpaudit attest  <endpoint>   write a signed attestation (a pin)
//	mcpaudit verify  <file.json>  verify an attestation's signature (+ optional re-check)
//	mcpaudit keygen               create an ed25519 signing keypair
//	mcpaudit guard                run the enforcing proxy in front of a server
//	mcpaudit serve                run the web UI
//	mcpaudit version
//
// Authorized use only. Scan servers you own or are permitted to assess.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dmoney25632/mcpaudit/attest"
	"github.com/dmoney25632/mcpaudit/checks"
	"github.com/dmoney25632/mcpaudit/guard"
	"github.com/dmoney25632/mcpaudit/internal/demoserver"
	"github.com/dmoney25632/mcpaudit/introspect"
	"github.com/dmoney25632/mcpaudit/llm"
	"github.com/dmoney25632/mcpaudit/policy"
	"github.com/dmoney25632/mcpaudit/report"
	"github.com/dmoney25632/mcpaudit/web"
)

// version is overridable at build time: -ldflags "-X main.version=1.2.3".
var version = "0.1.1"

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "scan":
		err = cmdScan(args)
	case "diff":
		err = cmdDiff(args)
	case "attest":
		err = cmdAttest(args)
	case "verify":
		err = cmdVerify(args)
	case "keygen":
		err = cmdKeygen(args)
	case "guard":
		err = cmdGuard(args)
	case "serve":
		err = cmdServe(args)
	case "demo":
		err = cmdDemo(args)
	case "version", "-v", "--version":
		fmt.Println("mcpaudit " + version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `mcpaudit `+version+` — scan, guard, and verify MCP servers

usage:
  mcpaudit scan   <endpoint> [--transport http|stdio] [--header 'K: V'] [--insecure] [--policy p.json] [--json] [--sarif] [--pin out.json] [--llm]
  mcpaudit diff   <endpoint> --pin pin.json [connection flags]
  mcpaudit attest <endpoint> --key key.priv [--out attestation.json] [connection flags]
  mcpaudit verify <attestation.json> [--pubkey HEX] [--recheck]
  mcpaudit keygen [--out key]
  mcpaudit guard  --upstream <endpoint> [--listen 127.0.0.1:8900] [--path /mcp] [--pin p.json] [--policy p.json] [--fail-closed] [connection flags]
  mcpaudit serve  [--addr 127.0.0.1:8080] [--allow-private]
  mcpaudit demo   [--addr 127.0.0.1:7999] [--path /mcp]   (a deliberately-vulnerable server to scan)
  mcpaudit version

connection flags (scan/diff/attest/guard): --transport, --header (repeatable), --insecure
endpoint: an http(s) URL, or a command line with --transport stdio (e.g. "npx some-mcp-server")
`)
}

// --- shared connection flags ---

type headerFlags map[string]string

func (h headerFlags) String() string { return "" }
func (h headerFlags) Set(v string) error {
	i := strings.Index(v, ":")
	if i < 0 {
		return fmt.Errorf("header must be 'Key: Value', got %q", v)
	}
	h[strings.TrimSpace(v[:i])] = strings.TrimSpace(v[i+1:])
	return nil
}

func addConnFlags(fs *flag.FlagSet) (*string, headerFlags, *bool) {
	transport := fs.String("transport", "http", "transport: http or stdio")
	headers := headerFlags{}
	fs.Var(headers, "header", "HTTP header 'Key: Value' (repeatable)")
	insecure := fs.Bool("insecure", false, "skip TLS verification (http)")
	return transport, headers, insecure
}

func specFrom(endpoint, transport string, headers headerFlags, insecure bool) introspect.Spec {
	return introspect.Spec{
		Transport: introspect.Transport(transport),
		Endpoint:  endpoint,
		Headers:   headers,
		Insecure:  insecure,
	}
}

func fetch(spec introspect.Spec) (*introspect.Manifest, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return introspect.Fetch(ctx, spec)
}

func loadPolicy(path string) (policy.Policy, error) {
	if path == "" {
		return policy.Default(), nil
	}
	return policy.Load(path)
}

// --- scan ---

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	transport, headers, insecure := addConnFlags(fs)
	polPath := fs.String("policy", "", "policy JSON file (optional)")
	asJSON := fs.Bool("json", false, "emit JSON instead of text")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 (for GitHub code scanning / CI)")
	pinOut := fs.String("pin", "", "write an unsigned attestation (pin) to this file")
	useLLM := fs.Bool("llm", false, "also run an LLM deep review of tool descriptions (sends tool definitions to MCPAUDIT_LLM_ENDPOINT; key from MCPAUDIT_LLM_API_KEY)")
	llmEndpoint := fs.String("llm-endpoint", "", "override the LLM chat-completions URL (default OpenAI; or set MCPAUDIT_LLM_ENDPOINT)")
	llmModel := fs.String("llm-model", "", "override the LLM model (or set MCPAUDIT_LLM_MODEL)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return fmt.Errorf("scan needs an <endpoint>")
	}
	pol, err := loadPolicy(*polPath)
	if err != nil {
		return err
	}
	m, err := fetch(specFrom(fs.Arg(0), *transport, headers, *insecure))
	if err != nil {
		return err
	}
	rep := checks.Evaluate(m, pol)

	if *useLLM {
		extra, err := runLLMReview(m, *llmEndpoint, *llmModel)
		if err != nil {
			// The LLM stage is advisory: warn, but still emit the static report.
			fmt.Fprintf(os.Stderr, "warning: LLM review skipped: %v\n", err)
		} else {
			rep = checks.Augment(rep, extra)
		}
	}

	switch {
	case *asSARIF:
		b, err := report.SARIF(rep, version)
		if err != nil {
			return err
		}
		os.Stdout.Write(append(b, '\n'))
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	default:
		fmt.Print(report.Text(rep))
	}
	if *pinOut != "" {
		att := attest.Build(m, rep.Grade, rep.Score, version)
		if err := writeJSON(*pinOut, att); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "\npin written to %s (unsigned — use `attest` to sign)\n", *pinOut)
	}
	return nil
}

// runLLMReview runs the opt-in LLM deep review and maps its findings to the
// checks.External shape the report folds in.
func runLLMReview(m *introspect.Manifest, endpoint, model string) ([]checks.External, error) {
	cfg := llm.FromEnv(llm.DefaultConfig())
	if endpoint != "" {
		cfg.Endpoint = endpoint
	}
	if model != "" {
		cfg.Model = model
	}
	rv, err := llm.NewHTTPReviewer(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout+5*time.Second)
	defer cancel()
	found, err := rv.Review(ctx, m.Tools)
	if err != nil {
		return nil, err
	}
	out := make([]checks.External, 0, len(found))
	for _, f := range found {
		out = append(out, checks.External{
			ID: "MCP-LLM-001", Title: f.Title, Severity: f.Severity,
			Category: "llm-review", Tool: f.Tool, Detail: f.Detail, Evidence: f.Evidence,
		})
	}
	return out, nil
}

// --- diff ---

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	transport, headers, insecure := addConnFlags(fs)
	pinPath := fs.String("pin", "", "pinned attestation file to compare against (required)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 || *pinPath == "" {
		return fmt.Errorf("diff needs an <endpoint> and --pin <file>")
	}
	var pinned attest.Attestation
	if err := readJSON(*pinPath, &pinned); err != nil {
		return err
	}
	m, err := fetch(specFrom(fs.Arg(0), *transport, headers, *insecure))
	if err != nil {
		return err
	}
	changes := attest.Diff(pinned, m)
	fmt.Print(report.Drift(changes))
	if len(changes) > 0 {
		os.Exit(3) // non-zero so CI can gate on drift
	}
	return nil
}

// --- attest ---

func cmdAttest(args []string) error {
	fs := flag.NewFlagSet("attest", flag.ExitOnError)
	transport, headers, insecure := addConnFlags(fs)
	keyPath := fs.String("key", "", "ed25519 private key file (hex) to sign with (required)")
	out := fs.String("out", "attestation.json", "output attestation file")
	polPath := fs.String("policy", "", "policy JSON file (optional)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 || *keyPath == "" {
		return fmt.Errorf("attest needs an <endpoint> and --key <file>")
	}
	pol, err := loadPolicy(*polPath)
	if err != nil {
		return err
	}
	keyHex, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	priv, err := attest.DecodePriv(string(keyHex))
	if err != nil {
		return err
	}
	m, err := fetch(specFrom(fs.Arg(0), *transport, headers, *insecure))
	if err != nil {
		return err
	}
	rep := checks.Evaluate(m, pol)
	att := attest.Build(m, rep.Grade, rep.Score, version)
	if err := attest.Sign(&att, priv); err != nil {
		return err
	}
	if err := writeJSON(*out, att); err != nil {
		return err
	}
	fmt.Printf("signed attestation written to %s\n  digest : %s\n  grade  : %s\n  signer : %s\n", *out, att.ManifestDigest, att.Grade, att.PublicKey)
	return nil
}

// --- verify ---

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubHex := fs.String("pubkey", "", "require this ed25519 public key (hex) as the signer")
	recheck := fs.Bool("recheck", false, "re-fetch the endpoint and report drift since the attestation")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return fmt.Errorf("verify needs an <attestation.json>")
	}
	var att attest.Attestation
	if err := readJSON(fs.Arg(0), &att); err != nil {
		return err
	}
	if err := attest.Verify(att, *pubHex); err != nil {
		return fmt.Errorf("signature INVALID: %w", err)
	}
	fmt.Printf("signature OK\n  server : %s\n  signer : %s\n  grade  : %s\n  pinned : %s\n", att.Server.Name, att.PublicKey, att.Grade, att.ManifestDigest)

	if *recheck {
		m, err := fetch(introspect.Spec{Transport: att.Transport, Endpoint: att.Endpoint})
		if err != nil {
			return fmt.Errorf("re-check fetch failed: %w", err)
		}
		changes := attest.Diff(att, m)
		fmt.Print("\n" + report.Drift(changes))
		if len(changes) > 0 {
			os.Exit(3)
		}
	}
	return nil
}

// --- keygen ---

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "key", "output basename: writes <out>.priv and <out>.pub")
	_ = fs.Parse(args)
	pub, priv, err := attest.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out+".priv", []byte(attest.EncodePriv(priv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(*out+".pub", []byte(attest.EncodePub(pub)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s.priv (keep secret, mode 0600) and %s.pub\n  public key: %s\n", *out, *out, attest.EncodePub(pub))
	return nil
}

// --- guard ---

func cmdGuard(args []string) error {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	transport, headers, insecure := addConnFlags(fs)
	upstream := fs.String("upstream", "", "upstream MCP endpoint to protect (required)")
	listen := fs.String("listen", "127.0.0.1:8900", "address to listen on")
	path := fs.String("path", "/mcp", "MCP endpoint path to expose")
	pinPath := fs.String("pin", "", "pinned attestation to enforce (optional)")
	polPath := fs.String("policy", "", "policy JSON file (optional)")
	failClosed := fs.Bool("fail-closed", false, "deny on any enforcement uncertainty")
	_ = fs.Parse(args)
	if *upstream == "" {
		return fmt.Errorf("guard needs --upstream <endpoint>")
	}
	pol, err := loadPolicy(*polPath)
	if err != nil {
		return err
	}
	if *failClosed {
		pol.FailClosed = true
	}
	var pinned *attest.Attestation
	if *pinPath != "" {
		var a attest.Attestation
		if err := readJSON(*pinPath, &a); err != nil {
			return err
		}
		pinned = &a
	}

	spec := specFrom(*upstream, *transport, headers, *insecure)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	up, err := introspect.Connect(ctx, spec)
	if err != nil {
		return fmt.Errorf("connect upstream: %w", err)
	}
	defer up.Close()

	logger := log.New(os.Stderr, "[guard] ", log.LstdFlags)
	g := guard.New(up, spec, pinned, pol, version, logger)

	mux := http.NewServeMux()
	mux.Handle(*path, g)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	fmt.Printf("mcpaudit guard %s protecting %s\n  listening http://%s%s  (fail_closed=%v, pin=%v)\n",
		version, *upstream, *listen, *path, pol.FailClosed, pinned != nil)
	return srv.ListenAndServe()
}

// --- serve (web UI) ---

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on")
	allowPrivate := fs.Bool("allow-private", false, "allow scanning loopback/private addresses (local dev)")
	_ = fs.Parse(args)
	h, err := web.Handler(version, *allowPrivate)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	fmt.Printf("mcpaudit web UI %s on http://%s  (allow_private=%v)\n", version, *addr, *allowPrivate)
	return srv.ListenAndServe()
}

// --- demo (vulnerable sample server) ---

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7999", "address to listen on")
	path := fs.String("path", "/mcp", "MCP endpoint path")
	_ = fs.Parse(args)
	mux := http.NewServeMux()
	mux.Handle(*path, demoserver.Handler())
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	fmt.Printf("mcpaudit DEMO (deliberately-vulnerable) MCP server on http://%s%s\n", *addr, *path)
	fmt.Printf("scan it with:  mcpaudit scan http://%s%s\n", *addr, *path)
	fmt.Printf("or in the UI:  mcpaudit serve --allow-private   then paste the URL above\n")
	return srv.ListenAndServe()
}

// --- small JSON file helpers ---

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
