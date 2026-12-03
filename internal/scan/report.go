package scan

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Version is the tool version.
const Version = "1.0.0"

type summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
}

type document struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Files    []string  `json:"files"`
	Summary  summary   `json:"summary"`
	Findings []Finding `json:"findings"`
	Patch    *string   `json:"patch,omitempty"`
}

func (r *Result) doc(withPatch bool) document {
	d := document{Tool: "agent-ci-hardening", Version: Version, Files: r.Files, Findings: r.Findings}
	if d.Findings == nil {
		d.Findings = []Finding{}
	}
	d.Summary.Total = len(r.Findings)
	for _, f := range r.Findings {
		switch f.Severity {
		case "critical":
			d.Summary.Critical++
		case "high":
			d.Summary.High++
		default:
			d.Summary.Medium++
		}
	}
	if withPatch {
		p := r.Patch()
		d.Patch = &p
	}
	return d
}

// JSON renders the result as indented JSON.
func (r *Result) JSON(withPatch bool) string {
	b, _ := json.MarshalIndent(r.doc(withPatch), "", "  ")
	return string(b) + "\n"
}

// Markdown renders the result as a Markdown report.
func (r *Result) Markdown(withPatch bool) string {
	d := r.doc(withPatch)
	var b strings.Builder
	b.WriteString("# CI hardening report\n\n")
	fmt.Fprintf(&b, "Files scanned: %d. Findings: %d (critical %d, high %d, medium %d).\n\n",
		len(d.Files), d.Summary.Total, d.Summary.Critical, d.Summary.High, d.Summary.Medium)
	if len(d.Findings) == 0 {
		b.WriteString("No findings.\n")
		return b.String()
	}
	b.WriteString("## Findings\n\n| Rule | Severity | Location | Problem |\n|---|---|---|---|\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "| %s | %s | %s:%d | %s |\n", f.ID, f.Severity, f.File, f.Line, f.Message)
	}
	b.WriteString("\n## Fixes\n\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "- %s %s:%d: %s\n", f.ID, f.File, f.Line, f.Fix)
	}
	if withPatch {
		b.WriteString("\n## Patch\n\n")
		if *d.Patch == "" {
			b.WriteString("No mechanical patch applies. Fix the findings by hand.\n")
		} else {
			b.WriteString("Apply with `git apply --unidiff-zero`.\n\n```diff\n" + *d.Patch + "```\n")
		}
	}
	return b.String()
}
