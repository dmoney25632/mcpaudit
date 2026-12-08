// Package policy defines the declarative rules the guard enforces and the
// scanner honors: how strict to be, which tool capabilities are allowed, and
// what to redact from tool results. Policies are plain JSON so they are easy to
// review and diff.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Policy is the enforcement configuration.
type Policy struct {
	// BlockSeverityAtOrAbove: the guard refuses to expose a tool (or blocks a
	// call) when a finding of this severity or higher attaches to it. One of
	// info, low, medium, high, critical. Default: high.
	BlockSeverityAtOrAbove string `json:"block_severity_at_or_above"`

	// DeniedToolVerbs: substrings that, if present in a tool name, are blocked by
	// the guard regardless of findings (e.g. "delete", "transfer").
	DeniedToolVerbs []string `json:"denied_tool_verbs,omitempty"`

	// AllowedTools: if non-empty, only these tool names may be called/exposed (an
	// allowlist). Empty means "all tools the severity gate permits".
	AllowedTools []string `json:"allowed_tools,omitempty"`

	// RedactPatterns: regular expressions whose matches are redacted from tool
	// results and audit logs before they reach the model.
	RedactPatterns []string `json:"redact_patterns,omitempty"`

	// FailClosed: when true, the guard denies on any enforcement uncertainty
	// (upstream error, drift it cannot evaluate). When false it fails open and
	// annotates instead.
	FailClosed bool `json:"fail_closed"`

	// SeverityOverrides remaps a check ID to a different severity for the whole
	// server, e.g. {"MCP-CAP-004": "low"}. The special values "ignore", "none",
	// "off", "allow" and "suppress" drop the finding entirely — use them to
	// accept a finding you have reviewed. Overrides change the grade and the
	// guard's severity gate, because they change the finding's effective
	// severity before either is computed.
	SeverityOverrides map[string]string `json:"severity_overrides,omitempty"`

	// ToolRules are per-tool adjustments, applied on top of the global ones. A
	// later matching rule wins over an earlier one, and a tool rule wins over a
	// global override.
	ToolRules []ToolRule `json:"tool_rules,omitempty"`
}

// ToolRule adjusts findings for the tools whose name matches Tool. Tool is an
// exact tool name, a prefix with a trailing "*" (e.g. "admin_*"), or "*" for
// every tool (including transport findings, which have no tool).
type ToolRule struct {
	Tool string `json:"tool"`
	// Ignore lists check IDs to suppress on matching tools — "I reviewed
	// MCP-CAP-004 on this tool and it is fine."
	Ignore []string `json:"ignore,omitempty"`
	// SeverityOverrides remaps a check ID to a different severity on matching
	// tools. The same ignore sentinels ("ignore"/"none"/…) drop the finding.
	SeverityOverrides map[string]string `json:"severity_overrides,omitempty"`
}

// MatchTool reports whether a tool name matches a ToolRule pattern. "*" matches
// anything; a trailing "*" is a prefix match; otherwise the match is exact.
func MatchTool(pattern, name string) bool {
	switch {
	case pattern == "*":
		return true
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	default:
		return pattern == name
	}
}

func isIgnoreValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "ignore", "none", "off", "allow", "suppress":
		return true
	}
	return false
}

// EffectiveSeverity resolves a finding's severity after policy overrides. It
// returns the (possibly remapped) severity string, or drop=true when policy
// suppresses the finding. orig is the check's built-in severity; id and tool
// identify the finding. Global overrides apply first, then every matching tool
// rule in order (the last one wins); any ignore sentinel at any stage drops it.
func (p Policy) EffectiveSeverity(id, tool, orig string) (sev string, drop bool) {
	sev = orig
	if v, ok := p.SeverityOverrides[id]; ok {
		if isIgnoreValue(v) {
			return "", true
		}
		sev = v
	}
	for _, r := range p.ToolRules {
		if !MatchTool(r.Tool, tool) {
			continue
		}
		for _, ig := range r.Ignore {
			if strings.EqualFold(strings.TrimSpace(ig), id) {
				return "", true
			}
		}
		if v, ok := r.SeverityOverrides[id]; ok {
			if isIgnoreValue(v) {
				return "", true
			}
			sev = v
		}
	}
	return sev, false
}

// Default returns a sensible starting policy.
func Default() Policy {
	return Policy{
		BlockSeverityAtOrAbove: "high",
		DeniedToolVerbs:        nil,
		RedactPatterns: []string{
			`(?i)(sk|pk)-[a-z0-9]{16,}`,                 // API-ish keys
			`(?i)bearer\s+[a-z0-9._\-]{16,}`,            // bearer tokens
			`(?i)xox[baprs]-[a-z0-9-]{10,}`,             // slack tokens
			`gh[pousr]_[A-Za-z0-9]{20,}`,                // github tokens
			`-----BEGIN [A-Z ]*PRIVATE KEY-----`,        // private keys
		},
		FailClosed: false,
	}
}

// Load reads a policy from a JSON file, filling unset fields from Default.
func Load(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	p := Default()
	if err := json.Unmarshal(b, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if p.BlockSeverityAtOrAbove == "" {
		p.BlockSeverityAtOrAbove = "high"
	}
	return p, nil
}
