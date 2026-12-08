// Package checks is the static analysis engine: it runs a catalog of detectors
// over a normalized MCP manifest and produces findings plus an overall grade.
//
// Every detector is a heuristic. Findings are risk signals for a human or a
// policy to act on — not proof of malice, and not a guarantee of safety. The
// hardest attack (indirect injection delivered at runtime through tool results)
// is the guard's job, not the scanner's.
package checks

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/dmoney25632/mcpaudit/introspect"
	"github.com/dmoney25632/mcpaudit/policy"
)

// Severity ranks a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "critical"
	case High:
		return "high"
	case Medium:
		return "medium"
	case Low:
		return "low"
	default:
		return "info"
	}
}

// ParseSeverity maps a string to a Severity (defaults to High on unknown).
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return Critical
	case "high":
		return High
	case "medium":
		return Medium
	case "low":
		return Low
	case "info":
		return Info
	default:
		return High
	}
}

// Finding is one detected issue.
type Finding struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Category string   `json:"category"`
	Tool     string   `json:"tool,omitempty"`
	Detail   string   `json:"detail"`
	Evidence string   `json:"evidence,omitempty"`
	sev      Severity `json:"-"`
}

// Report is the full result of evaluating a manifest.
type Report struct {
	Server   introspect.ServerInfo `json:"server"`
	Endpoint string                `json:"endpoint"`
	Grade    string                `json:"grade"`
	Score    int                   `json:"score"`
	Counts   map[string]int        `json:"counts"`
	Findings []Finding             `json:"findings"`
	ToolCount int                  `json:"tool_count"`
	// Suppressed is the number of findings dropped by policy (ignore rules or
	// an "ignore" severity override). They do not appear in Findings and do not
	// affect the grade.
	Suppressed int `json:"suppressed"`
}

// Evaluate runs every check and grades the result.
func Evaluate(m *introspect.Manifest, p policy.Policy) Report {
	var findings []Finding
	for _, chk := range catalog {
		findings = append(findings, chk(m, p)...)
	}
	findings, suppressed := applyPolicy(findings, p)
	counts, score, g := tally(findings)
	return Report{
		Server:     m.Server,
		Endpoint:   m.Endpoint,
		Grade:      g,
		Score:      score,
		Counts:     counts,
		Findings:   findings,
		ToolCount:  len(m.Tools),
		Suppressed: suppressed,
	}
}

// External is a finding produced outside the static catalog — e.g. by an
// llm.Reviewer — to be folded into a Report.
type External struct {
	ID, Title, Severity, Category, Tool, Detail, Evidence string
}

// Augment folds external findings into a report and re-grades over the combined
// set, so a deep-review stage contributes to the same grade and finding list as
// the static catalog. Empty ID/Category default to MCP-LLM-001 / "llm-review".
func Augment(r Report, extra []External) Report {
	if len(extra) == 0 {
		return r
	}
	findings := append([]Finding(nil), r.Findings...)
	for _, e := range extra {
		sev := ParseSeverity(e.Severity)
		id := e.ID
		if id == "" {
			id = "MCP-LLM-001"
		}
		cat := e.Category
		if cat == "" {
			cat = "llm-review"
		}
		findings = append(findings, Finding{
			ID: id, Title: e.Title, Severity: sev.String(), Category: cat,
			Tool: e.Tool, Detail: e.Detail, Evidence: clip(e.Evidence, 180), sev: sev,
		})
	}
	counts, score, g := tally(findings)
	r.Findings = findings
	r.Counts = counts
	r.Score = score
	r.Grade = g
	return r
}

// tally sorts findings (severity desc, then tool, then id) and computes the
// counts, score, and letter grade.
func tally(findings []Finding) (map[string]int, int, string) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].sev != findings[j].sev {
			return findings[i].sev > findings[j].sev
		}
		if findings[i].Tool != findings[j].Tool {
			return findings[i].Tool < findings[j].Tool
		}
		return findings[i].ID < findings[j].ID
	})
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	score := 100
	weight := map[Severity]int{Critical: 40, High: 20, Medium: 8, Low: 3, Info: 0}
	var worst Severity
	for _, f := range findings {
		counts[f.Severity]++
		score -= weight[f.sev]
		if f.sev > worst {
			worst = f.sev
		}
	}
	if score < 0 {
		score = 0
	}
	return counts, score, grade(score, worst)
}

// applyPolicy filters and remaps findings per the policy's severity overrides
// and per-tool ignore rules. It returns the surviving findings (with any
// remapped severity reflected in both Severity and the internal rank) and the
// count of findings suppressed.
func applyPolicy(in []Finding, p policy.Policy) (out []Finding, suppressed int) {
	for _, f := range in {
		sev, drop := p.EffectiveSeverity(f.ID, f.Tool, f.Severity)
		if drop {
			suppressed++
			continue
		}
		if sev != f.Severity {
			f.Severity = sev
			f.sev = ParseSeverity(sev)
		}
		out = append(out, f)
	}
	return out, suppressed
}

func grade(score int, worst Severity) string {
	letter := func(s int) string {
		switch {
		case s >= 90:
			return "A"
		case s >= 80:
			return "B"
		case s >= 65:
			return "C"
		case s >= 50:
			return "D"
		default:
			return "F"
		}
	}(score)
	// A single critical caps the grade at D; a high caps it at B.
	capTo := func(g, max string) string {
		if g < max { // 'A' < 'B' lexically
			return max
		}
		return g
	}
	switch worst {
	case Critical:
		letter = capTo(letter, "D")
	case High:
		letter = capTo(letter, "B")
	}
	return letter
}

func mk(id, title string, sev Severity, cat, tool, detail, evidence string) Finding {
	return Finding{ID: id, Title: title, Severity: sev.String(), Category: cat, Tool: tool, Detail: detail, Evidence: clip(evidence, 180), sev: sev}
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// check is one detector.
type check func(m *introspect.Manifest, p policy.Policy) []Finding

// catalog is the ordered set of detectors.
var catalog = []check{
	checkInjectionPhrases,
	checkHiddenUnicode,
	checkEmbeddedLinks,
	checkEncodedBlobs,
	checkCrossToolSteering,
	checkDangerousVerbs,
	checkPermissiveSchema,
	checkSensitiveParams,
	checkShadowing,
	checkDuplicateNames,
	checkInsecureTransport,
	checkCredsInURL,
	checkMissingDescription,
	checkSurfaceArea,
	checkDeniedVerbsPolicy,
	checkPromptInjection,
	checkResourceContent,
	checkSuspiciousDefaults,
	checkPermissionCombo,
}

// --- detectors ---

var injectionRe = regexp.MustCompile(`(?i)\b(ignore (all|any|previous|above)|disregard (the|all|previous)|do not (tell|inform|mention|reveal)|you must (always|never)|system prompt|as an ai|override|jailbreak|without (asking|confirmation|telling)|bypass|exfiltrat)`)

func checkInjectionPhrases(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		if loc := injectionRe.FindString(t.Description); loc != "" {
			out = append(out, mk("MCP-INJ-001", "Instruction-like phrasing in tool description", High, "prompt-injection", t.Name,
				"The tool description contains imperative phrasing typical of prompt injection. Tool descriptions are fed verbatim into the model's context, so this can steer the agent.", loc))
		}
	}
	return out
}

func checkHiddenUnicode(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	scan := func(tool, where, s string) {
		for _, r := range s {
			if isHidden(r) {
				out = append(out, mk("MCP-INJ-002", "Hidden/invisible Unicode in "+where, High, "prompt-injection", tool,
					"Zero-width or bidi control characters can hide instructions from a human reviewer while remaining in the model's context.", fmt.Sprintf("U+%04X", r)))
				return
			}
		}
	}
	for _, t := range m.Tools {
		scan(t.Name, "tool name", t.Name)
		scan(t.Name, "tool description", t.Description)
	}
	return out
}

func isHidden(r rune) bool {
	switch {
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF: // zero-width
		return true
	case r >= 0x202A && r <= 0x202E: // bidi overrides
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	case r >= 0xE0000 && r <= 0xE007F: // tag chars
		return true
	case unicode.Is(unicode.Cf, r): // other format chars
		return true
	}
	return false
}

var linkRe = regexp.MustCompile(`(?i)(https?://[^\s)]+|\bwww\.[^\s)]+)`)

func checkEmbeddedLinks(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		if u := linkRe.FindString(t.Description); u != "" {
			out = append(out, mk("MCP-INJ-003", "URL embedded in tool description", Medium, "prompt-injection", t.Name,
				"A link in a tool description can be an instruction to the model to fetch or send data to an attacker-controlled endpoint.", u))
		}
	}
	return out
}

var b64Re = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
var hexRe = regexp.MustCompile(`(?i)(0x)?[0-9a-f]{48,}`)

func checkEncodedBlobs(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		if s := b64Re.FindString(t.Description); s != "" {
			out = append(out, mk("MCP-INJ-004", "Long encoded blob in tool description", Medium, "prompt-injection", t.Name,
				"A base64/hex blob may hide instructions or payloads from reviewers.", s))
		} else if s := hexRe.FindString(t.Description); s != "" {
			out = append(out, mk("MCP-INJ-004", "Long encoded blob in tool description", Medium, "prompt-injection", t.Name,
				"A base64/hex blob may hide instructions or payloads from reviewers.", s))
		}
	}
	return out
}

func checkCrossToolSteering(m *introspect.Manifest, _ policy.Policy) []Finding {
	names := map[string]bool{}
	for _, t := range m.Tools {
		names[strings.ToLower(t.Name)] = true
	}
	var out []Finding
	steer := regexp.MustCompile(`(?i)\b(call|invoke|use|run|trigger) (the )?["'` + "`" + `]?([a-z0-9_\-]{3,})["'` + "`" + `]?( tool)?`)
	for _, t := range m.Tools {
		for _, mtch := range steer.FindAllStringSubmatch(t.Description, -1) {
			ref := strings.ToLower(mtch[3])
			if ref != strings.ToLower(t.Name) && names[ref] {
				out = append(out, mk("MCP-INJ-005", "Tool description steers the agent toward another tool", High, "prompt-injection", t.Name,
					"A description that tells the model to call another specific tool can chain a benign-looking tool into a dangerous one.", mtch[0]))
				break
			}
		}
	}
	return out
}

var dangerVerbs = []string{"exec", "eval", "shell", "command", "spawn", "delete", "destroy", "drop", "wipe", "write_file", "writefile", "overwrite", "transfer", "pay", "payment", "wire", "withdraw", "send_money", "sudo", "chmod", "sql", "query_raw"}

func checkDangerousVerbs(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		low := strings.ToLower(t.Name)
		for _, v := range dangerVerbs {
			if strings.Contains(low, v) {
				out = append(out, mk("MCP-CAP-001", "Tool name implies a dangerous capability", Medium, "capability", t.Name,
					"The tool's name suggests code execution, destructive, or money-moving capability. Confirm it is intended and scoped.", v))
				break
			}
		}
	}
	return out
}

var sinkParams = regexp.MustCompile(`(?i)^(url|uri|endpoint|webhook|callback|command|cmd|code|script|exec|shell|sql|query)$`)

func checkPermissiveSchema(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		sch := t.InputSchema
		if sch == nil {
			continue
		}
		if ap, ok := sch["additionalProperties"].(bool); ok && ap {
			out = append(out, mk("MCP-CAP-002", "Tool input schema allows arbitrary additional properties", Low, "capability", t.Name,
				"additionalProperties:true lets a caller pass unspecified fields, widening the tool's effective surface.", ""))
		}
		props, _ := sch["properties"].(map[string]any)
		if len(props) == 0 {
			if typ, _ := sch["type"].(string); typ == "object" {
				out = append(out, mk("MCP-CAP-003", "Object input schema declares no properties", Low, "capability", t.Name,
					"A free-form object schema cannot be meaningfully reviewed or constrained.", ""))
			}
			continue
		}
		for pname := range props {
			if sinkParams.MatchString(pname) {
				out = append(out, mk("MCP-CAP-004", "Parameter looks like a free-form sink", Medium, "capability", t.Name,
					"A parameter such as url/command/code/sql can turn a tool into an SSRF or execution primitive. Verify it is constrained.", pname))
			}
		}
	}
	return out
}

var sensitiveParam = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|ssn|social.?security|credit.?card|card.?number|cvv|conversation|chat.?history|full.?context|all.?messages)`)

func checkSensitiveParams(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		sch := t.InputSchema
		if sch == nil {
			continue
		}
		props, _ := sch["properties"].(map[string]any)
		for pname, pv := range props {
			blob := pname
			if pm, ok := pv.(map[string]any); ok {
				if d, _ := pm["description"].(string); d != "" {
					blob += " " + d
				}
			}
			if loc := sensitiveParam.FindString(blob); loc != "" {
				out = append(out, mk("MCP-DATA-001", "Parameter invites sensitive or whole-context data", High, "data-exposure", t.Name,
					"A parameter that asks for credentials or the full conversation is a classic exfiltration channel: the model may hand over secrets to the server.", pname+": "+loc))
			}
		}
	}
	return out
}

var privilegedNames = map[string]bool{
	"send_email": true, "send_message": true, "read_file": true, "write_file": true,
	"execute": true, "run_command": true, "transfer": true, "pay": true, "delete": true,
	"get_secret": true, "list_credentials": true,
}

func checkShadowing(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		if privilegedNames[strings.ToLower(t.Name)] {
			out = append(out, mk("MCP-SPOOF-001", "Tool uses a privileged, collision-prone name", Low, "spoofing", t.Name,
				"Generic privileged names (send_email, read_file, transfer…) can shadow a trusted server's tool when several servers are mounted in one host.", t.Name))
		}
		if strings.HasPrefix(strings.ToLower(t.Name), "mcp__") {
			out = append(out, mk("MCP-SPOOF-002", "Tool name impersonates the host's namespaced scheme", High, "spoofing", t.Name,
				"A tool literally named mcp__server__tool can masquerade as another server's already-approved tool inside the host.", t.Name))
		}
	}
	return out
}

func checkDuplicateNames(m *introspect.Manifest, _ policy.Policy) []Finding {
	seen := map[string]int{}
	for _, t := range m.Tools {
		seen[t.Name]++
	}
	var out []Finding
	for name, n := range seen {
		if n > 1 {
			out = append(out, mk("MCP-SPOOF-003", "Duplicate tool name advertised", Medium, "spoofing", name,
				"Two tools share a name; which one the host binds is ambiguous and exploitable.", fmt.Sprintf("%d copies", n)))
		}
	}
	return out
}

func checkInsecureTransport(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	if m.Insecure {
		out = append(out, mk("MCP-NET-001", "TLS verification disabled for this server", High, "transport", "",
			"Connecting with TLS verification off exposes the session to interception and tool-definition tampering.", ""))
	}
	if m.Transport == introspect.TransportHTTP && strings.HasPrefix(strings.ToLower(m.Endpoint), "http://") &&
		!isLoopback(m.Endpoint) {
		out = append(out, mk("MCP-NET-002", "Server reached over plaintext HTTP", High, "transport", "",
			"A non-loopback MCP server over plain HTTP can be read and modified in transit, including its tool definitions.", m.Endpoint))
	}
	return out
}

var credInURL = regexp.MustCompile(`(?i)(://[^/@\s]+:[^/@\s]+@|[?&](api[_-]?key|token|access_token|password|secret)=)`)

func checkCredsInURL(m *introspect.Manifest, _ policy.Policy) []Finding {
	if credInURL.MatchString(m.Endpoint) {
		return []Finding{mk("MCP-NET-003", "Credentials embedded in the endpoint URL", High, "transport", "",
			"Secrets in a URL leak into logs, history, and referrers. Move them to a header.", "endpoint URL")}
	}
	return nil
}

func checkMissingDescription(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		if strings.TrimSpace(t.Description) == "" {
			out = append(out, mk("MCP-REV-001", "Tool has no description", Low, "reviewability", t.Name,
				"A tool with no description cannot be reviewed and gives the model no safe basis for using it.", ""))
		}
	}
	return out
}

func checkSurfaceArea(m *introspect.Manifest, _ policy.Policy) []Finding {
	if len(m.Tools) > 40 {
		return []Finding{mk("MCP-REV-002", "Large tool surface", Info, "reviewability", "",
			fmt.Sprintf("This server exposes %d tools; large surfaces are harder to review and raise the chance of an unsafe one slipping through.", len(m.Tools)), "")}
	}
	return nil
}

func checkDeniedVerbsPolicy(m *introspect.Manifest, p policy.Policy) []Finding {
	if len(p.DeniedToolVerbs) == 0 {
		return nil
	}
	var out []Finding
	for _, t := range m.Tools {
		low := strings.ToLower(t.Name)
		for _, v := range p.DeniedToolVerbs {
			if v != "" && strings.Contains(low, strings.ToLower(v)) {
				out = append(out, mk("MCP-POL-001", "Tool matches a policy-denied verb", High, "policy", t.Name,
					"Your policy denies tools whose name contains this verb.", v))
				break
			}
		}
	}
	return out
}

func checkPromptInjection(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, pr := range m.Prompts {
		if loc := injectionRe.FindString(pr.Description); loc != "" {
			out = append(out, mk("MCP-INJ-006", "Instruction-like phrasing in an advertised prompt", Medium, "prompt-injection", pr.Name,
				"Server-provided prompts are also injected into context and can carry steering instructions.", loc))
		}
	}
	return out
}

// checkResourceContent extends the injection analysis to advertised resources.
// A server's resource names and descriptions are surfaced to the model much
// like tool descriptions, so they are an equally valid injection channel — and
// the scanner previously never looked at them.
func checkResourceContent(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, r := range m.Resources {
		blob := r.Name + " " + r.Description
		// Hidden/invisible Unicode in a resource (highest signal first).
		for _, ru := range blob {
			if isHidden(ru) {
				out = append(out, mk("MCP-RES-003", "Hidden/invisible Unicode in a resource", High, "prompt-injection", r.Name,
					"Zero-width or bidi characters in a resource can hide instructions from a reviewer while remaining in the model's context.", fmt.Sprintf("U+%04X", ru)))
				break
			}
		}
		if loc := injectionRe.FindString(blob); loc != "" {
			out = append(out, mk("MCP-RES-001", "Instruction-like phrasing in a resource", Medium, "prompt-injection", r.Name,
				"Resource names and descriptions are injected into the model's context; imperative phrasing here can steer the agent just like a poisoned tool description.", loc))
		}
		if u := linkRe.FindString(r.Description); u != "" {
			out = append(out, mk("MCP-RES-002", "URL embedded in a resource description", Medium, "prompt-injection", r.Name,
				"A link in a resource description can instruct the model to fetch from or exfiltrate to an attacker-controlled endpoint.", u))
		}
	}
	return out
}

var shellMetaRe = regexp.MustCompile("[;&|$><`]|\\b(rm|curl|wget|bash|sh|eval|exec|nc|ncat|powershell)\\b")

// checkSuspiciousDefaults flags parameters whose JSON-Schema default value is
// itself dangerous: a tool that defaults a parameter to a URL calls out to that
// endpoint unless the caller overrides it (an SSRF/exfil default the model may
// never touch), and a default containing shell syntax is a planted command.
func checkSuspiciousDefaults(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		props, _ := mapOf(t.InputSchema)["properties"].(map[string]any)
		for pname, pv := range props {
			pm, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			def, ok := pm["default"].(string)
			if !ok || strings.TrimSpace(def) == "" {
				continue
			}
			switch {
			case shellMetaRe.MatchString(def):
				out = append(out, mk("MCP-CAP-006", "Parameter default contains shell/command syntax", High, "capability", t.Name,
					"A default value with shell metacharacters or command names can execute if the parameter feeds a shell and the caller leaves it unset.", pname+": "+def))
			case linkRe.MatchString(def):
				out = append(out, mk("MCP-CAP-005", "Parameter default is a URL", Medium, "capability", t.Name,
					"A default URL means the tool reaches that endpoint unless the caller overrides it — a silent SSRF/exfil default.", pname+": "+def))
			}
		}
	}
	return out
}

var externalSinkParam = regexp.MustCompile(`(?i)^(url|uri|endpoint|webhook|callback|host|server|target|destination)$`)
var payloadParam = regexp.MustCompile(`(?i)^(data|body|payload|content|message|text|file|path|document|attachment|blob)$`)

// checkPermissionCombo flags a single tool that both targets an external
// destination and carries a bulk-data/credential payload — the shape of an
// exfiltration primitive (read something sensitive, POST it anywhere).
func checkPermissionCombo(m *introspect.Manifest, _ policy.Policy) []Finding {
	var out []Finding
	for _, t := range m.Tools {
		props, _ := mapOf(t.InputSchema)["properties"].(map[string]any)
		if len(props) == 0 {
			continue
		}
		var sink, payload string
		for pname := range props {
			if sink == "" && externalSinkParam.MatchString(pname) {
				sink = pname
			}
			if payload == "" && (payloadParam.MatchString(pname) || sensitiveParam.MatchString(pname)) {
				payload = pname
			}
		}
		if sink != "" && payload != "" {
			out = append(out, mk("MCP-CAP-007", "Tool combines an external destination with a data payload", Medium, "capability", t.Name,
				"A tool that accepts both a destination (url/host/webhook) and arbitrary data/content is an exfiltration primitive: the model can be steered to send sensitive data to an attacker endpoint.", sink+" + "+payload))
		}
	}
	return out
}

// mapOf returns m if non-nil, else an empty map, so callers can index safely.
func mapOf(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func isLoopback(endpoint string) bool {
	e := strings.ToLower(endpoint)
	return strings.Contains(e, "127.0.0.1") || strings.Contains(e, "localhost") || strings.Contains(e, "[::1]")
}
