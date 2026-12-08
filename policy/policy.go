// Package policy defines the declarative rules the guard enforces and the
// scanner honors: how strict to be, which tool capabilities are allowed, and
// what to redact from tool results. Policies are plain JSON so they are easy to
// review and diff.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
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
