package report

import (
	"encoding/json"

	"github.com/dmoney25632/mcpaudit/checks"
)

// SARIF renders a scan Report as a SARIF 2.1.0 document. SARIF ("Static
// Analysis Results Interchange Format") is the format GitHub code scanning and
// most CI security dashboards ingest, so `mcpaudit scan --sarif` drops straight
// into a pipeline:
//
//	mcpaudit scan https://host/mcp --sarif > mcpaudit.sarif
//	# then upload mcpaudit.sarif with github/codeql-action/upload-sarif
//
// Each mcpaudit finding becomes a SARIF result; each distinct check ID becomes a
// reporting rule. Because findings describe a remote server's tool definitions
// (not lines in the local repo), results carry a logical location naming the
// tool rather than a physical source location.
const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	infoURI      = "https://github.com/dmoney25632/mcpaudit"
)

// SARIF marshals the report into an indented SARIF 2.1.0 JSON document.
// toolVersion is stamped as the driver version (the running mcpaudit version).
func SARIF(r checks.Report, toolVersion string) ([]byte, error) {
	return json.MarshalIndent(buildSARIF(r, toolVersion), "", "  ")
}

func buildSARIF(r checks.Report, toolVersion string) sarifLog {
	// One rule per distinct check ID, in first-seen (severity-sorted) order.
	var rules []sarifRule
	ruleIndex := map[string]int{}
	for _, f := range r.Findings {
		if _, ok := ruleIndex[f.ID]; ok {
			continue
		}
		ruleIndex[f.ID] = len(rules)
		rules = append(rules, sarifRule{
			ID:               f.ID,
			Name:             f.ID,
			ShortDescription: sarifText{Text: f.Title},
			FullDescription:  sarifText{Text: f.Detail},
			Help:             sarifText{Text: f.Detail},
			DefaultConfiguration: sarifConfig{Level: sarifLevel(f.Severity)},
			Properties: sarifRuleProps{
				Category:         f.Category,
				SecuritySeverity: securitySeverity(f.Severity),
				Tags:             []string{"security", "mcp", f.Category},
			},
		})
	}

	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		msg := f.Title + ". " + f.Detail
		if f.Evidence != "" {
			msg += " (evidence: " + f.Evidence + ")"
		}
		res := sarifResult{
			RuleID:    f.ID,
			RuleIndex: ruleIndex[f.ID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifText{Text: msg},
			PartialFingerprints: map[string]string{
				"mcpauditFindingV1": fingerprint(f),
			},
		}
		if f.Tool != "" {
			res.Locations = []sarifLocation{{
				LogicalLocations: []sarifLogicalLocation{{
					Name:               f.Tool,
					FullyQualifiedName: "tool/" + f.Tool,
					Kind:               "function",
				}},
			}}
		}
		results = append(results, res)
	}

	return sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "mcpaudit",
				InformationURI: infoURI,
				Version:        toolVersion,
				Rules:          rules,
			}},
			Results: results,
			Properties: sarifRunProps{
				Server:   r.Server.Name,
				Endpoint: r.Endpoint,
				Grade:    r.Grade,
				Score:    r.Score,
			},
		}},
	}
}

// fingerprint is a stable key for a finding so a CI dashboard can track it
// across re-scans without treating a re-run as a new alert.
func fingerprint(f checks.Finding) string {
	return f.ID + "|" + f.Tool + "|" + f.Evidence
}

// sarifLevel maps an mcpaudit severity to a SARIF result level.
func sarifLevel(sev string) string {
	switch checks.ParseSeverity(sev) {
	case checks.Critical, checks.High:
		return "error"
	case checks.Medium:
		return "warning"
	case checks.Low:
		return "note"
	default:
		return "none"
	}
}

// securitySeverity is the CVSS-like number GitHub uses to bucket alerts
// (>=9 critical, >=7 high, >=4 medium, >0 low).
func securitySeverity(sev string) string {
	switch checks.ParseSeverity(sev) {
	case checks.Critical:
		return "9.0"
	case checks.High:
		return "7.5"
	case checks.Medium:
		return "5.0"
	case checks.Low:
		return "3.0"
	default:
		return "0.0"
	}
}

// --- SARIF 2.1.0 document shape (only the fields we emit) ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties sarifRunProps  `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Category         string   `json:"category"`
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRunProps struct {
	Server   string `json:"server,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Grade    string `json:"grade"`
	Score    int    `json:"score"`
}
