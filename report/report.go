// Package report renders a scan Report (and drift) as readable terminal text.
package report

import (
	"fmt"
	"strings"

	"github.com/dmoney25632/mcpaudit/attest"
	"github.com/dmoney25632/mcpaudit/checks"
)

// Text renders a human-readable scan report.
func Text(r checks.Report) string {
	var b strings.Builder
	name := r.Server.Name
	if name == "" {
		name = "(unnamed server)"
	}
	fmt.Fprintf(&b, "MCP SECURITY REPORT\n")
	fmt.Fprintf(&b, "  server    : %s %s\n", name, r.Server.Version)
	fmt.Fprintf(&b, "  endpoint  : %s\n", r.Endpoint)
	fmt.Fprintf(&b, "  tools     : %d\n", r.ToolCount)
	fmt.Fprintf(&b, "  grade     : %s  (score %d/100)\n", r.Grade, r.Score)
	fmt.Fprintf(&b, "  findings  : %d critical, %d high, %d medium, %d low, %d info\n",
		r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"])
	if r.Suppressed > 0 {
		fmt.Fprintf(&b, "  suppressed: %d finding(s) accepted by policy\n", r.Suppressed)
	}
	b.WriteString("\n")

	if len(r.Findings) == 0 {
		b.WriteString("  No findings. (Heuristic scan — not a guarantee of safety.)\n")
		return b.String()
	}
	for _, f := range r.Findings {
		tool := ""
		if f.Tool != "" {
			tool = "  [tool: " + f.Tool + "]"
		}
		fmt.Fprintf(&b, "  %-8s %s%s\n", strings.ToUpper(f.Severity), f.Title, tool)
		fmt.Fprintf(&b, "           %s  (%s)\n", f.ID, f.Category)
		fmt.Fprintf(&b, "           %s\n", wrap(f.Detail, 72, "           "))
		if f.Evidence != "" {
			fmt.Fprintf(&b, "           evidence: %s\n", f.Evidence)
		}
		b.WriteString("\n")
	}
	b.WriteString("  Grades are risk signals from heuristics, not a guarantee of safety.\n")
	return b.String()
}

// Drift renders an attestation diff.
func Drift(changes []attest.Change) string {
	if len(changes) == 0 {
		return "No drift: the server's tools are unchanged since the pin. ✓\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DRIFT DETECTED: %d change(s) since the pinned attestation\n", len(changes))
	fmt.Fprintf(&b, "(a server that mutates its tools after approval is a rug-pull signal)\n\n")
	for _, c := range changes {
		fmt.Fprintf(&b, "  %-9s %s — %s\n", strings.ToUpper(string(c.Kind)), c.Tool, c.Note)
	}
	return b.String()
}

func wrap(s string, width int, indent string) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := ""
	for _, w := range words {
		if line != "" && len(line)+1+len(w) > width {
			b.WriteString(line)
			b.WriteString("\n")
			b.WriteString(indent)
			line = w
		} else if line == "" {
			line = w
		} else {
			line += " " + w
		}
	}
	b.WriteString(line)
	return b.String()
}
