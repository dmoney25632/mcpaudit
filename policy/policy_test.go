package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMatchTool(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"*", "anything", true},
		{"*", "", true},
		{"send_email", "send_email", true},
		{"send_email", "send_sms", false},
		{"admin_*", "admin_reset", true},
		{"admin_*", "user_reset", false},
		{"exact", "exactly", false},
	}
	for _, c := range cases {
		if got := MatchTool(c.pattern, c.name); got != c.want {
			t.Errorf("MatchTool(%q,%q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestEffectiveSeverityGlobalOverride(t *testing.T) {
	p := Default()
	p.SeverityOverrides = map[string]string{
		"MCP-CAP-004": "low",
		"MCP-REV-002": "ignore",
	}
	if sev, drop := p.EffectiveSeverity("MCP-CAP-004", "fetch", "medium"); drop || sev != "low" {
		t.Errorf("remap: got (%q,%v), want (low,false)", sev, drop)
	}
	if _, drop := p.EffectiveSeverity("MCP-REV-002", "", "info"); !drop {
		t.Error("expected MCP-REV-002 to be dropped by ignore override")
	}
	if sev, drop := p.EffectiveSeverity("MCP-INJ-001", "x", "high"); drop || sev != "high" {
		t.Errorf("unmatched finding should pass through unchanged, got (%q,%v)", sev, drop)
	}
}

func TestEffectiveSeverityToolRules(t *testing.T) {
	p := Default()
	p.ToolRules = []ToolRule{
		{Tool: "fetch", Ignore: []string{"MCP-CAP-004"}},
		{Tool: "admin_*", SeverityOverrides: map[string]string{"MCP-CAP-001": "critical"}},
	}
	// Ignored on the exact tool.
	if _, drop := p.EffectiveSeverity("MCP-CAP-004", "fetch", "medium"); !drop {
		t.Error("expected MCP-CAP-004 ignored on fetch")
	}
	// But not on a different tool.
	if _, drop := p.EffectiveSeverity("MCP-CAP-004", "search", "medium"); drop {
		t.Error("MCP-CAP-004 should survive on a non-matching tool")
	}
	// Prefix rule remaps severity.
	if sev, _ := p.EffectiveSeverity("MCP-CAP-001", "admin_delete", "medium"); sev != "critical" {
		t.Errorf("prefix remap: got %q, want critical", sev)
	}
}

func TestEffectiveSeverityToolRuleBeatsGlobal(t *testing.T) {
	p := Default()
	p.SeverityOverrides = map[string]string{"MCP-CAP-004": "low"}
	p.ToolRules = []ToolRule{{Tool: "danger", SeverityOverrides: map[string]string{"MCP-CAP-004": "critical"}}}
	if sev, _ := p.EffectiveSeverity("MCP-CAP-004", "danger", "medium"); sev != "critical" {
		t.Errorf("tool rule should beat global: got %q, want critical", sev)
	}
	if sev, _ := p.EffectiveSeverity("MCP-CAP-004", "other", "medium"); sev != "low" {
		t.Errorf("global override should still apply elsewhere: got %q, want low", sev)
	}
}

func TestLoadRoundTripsNewFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	src := `{
	  "block_severity_at_or_above": "medium",
	  "severity_overrides": {"MCP-CAP-004": "low"},
	  "tool_rules": [{"tool": "fetch", "ignore": ["MCP-CAP-004"]}]
	}`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.SeverityOverrides["MCP-CAP-004"] != "low" {
		t.Errorf("severity_overrides not loaded: %+v", p.SeverityOverrides)
	}
	if len(p.ToolRules) != 1 || p.ToolRules[0].Tool != "fetch" || len(p.ToolRules[0].Ignore) != 1 {
		t.Errorf("tool_rules not loaded: %+v", p.ToolRules)
	}
	// Built-in redact defaults should still be present (Load fills from Default).
	if len(p.RedactPatterns) == 0 {
		t.Error("expected default redact patterns to be filled in")
	}
	// Sanity: it re-marshals.
	if _, err := json.Marshal(p); err != nil {
		t.Fatal(err)
	}
}
