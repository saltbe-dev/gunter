// Package report builds the audit report: grade A–F, findings by severity,
// each with what it is, why it matters, evidence and how to fix it, plus
// which checklist items were checked and how.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/knowledge"
)

// Format of the JSON report.
const Format = "gunter-report/1"

// ItemStatus says how one checklist item was covered.
type ItemStatus struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Kind     string `json:"kind"`
	Coverage string `json:"coverage"` // e.g. "static rules, review", "not checked"
	Open     int    `json:"open"`
}

// Report is what "gunter audit" writes.
type Report struct {
	Format    string             `json:"format"`
	Project   string             `json:"project"`
	Name      string             `json:"name"`
	Generated time.Time          `json:"generated"`
	Commit    string             `json:"commit,omitempty"`
	Grade     string             `json:"grade"`
	Counts    map[string]int     `json:"counts"`
	Findings  []findings.Finding `json:"findings"`
	// FixedNow are findings this scan closed.
	FixedNow  []findings.Finding `json:"fixed_now,omitempty"`
	Checklist []ItemStatus       `json:"checklist"`
	Notes     []string           `json:"notes,omitempty"`
	Tools     []string           `json:"tools,omitempty"`
}

// staticItems are the checklist items Gunter's built-in rules look at.
var staticItems = map[string]bool{
	"GA-01": true, "GA-02": true, "GA-03": true, "GA-04": true, "GA-06": true, "GA-07": true, "GA-09": true,
	"GA-12": true, "GA-13": true, "GA-15": true, "GA-16": true, "GA-17": true, "GA-18": true,
}

// Coverage inputs.
type Coverage struct {
	Static     bool
	Reviewed   bool
	NotChecked []string // from the review
	Dynamic    map[string]bool
}

// Build assembles a report from a project's open findings.
func Build(p *findings.Project, cov Coverage, fixedNow []findings.Finding, notes, tools []string) *Report {
	open := p.Open()
	r := &Report{Format: Format, Project: p.ID, Name: p.Name, Generated: time.Now().UTC(), Grade: findings.Grade(open),
		Counts: findings.Counts(open), Findings: open, FixedNow: fixedNow, Notes: notes, Tools: tools}
	if r.Findings == nil {
		r.Findings = []findings.Finding{}
	}
	if n := len(p.Scans); n > 0 {
		r.Commit = p.Scans[n-1].Commit
	}
	perItem := map[string]int{}
	for _, f := range open {
		perItem[f.Checklist]++
	}
	skip := map[string]bool{}
	for _, id := range cov.NotChecked {
		skip[id] = true
	}
	for _, it := range knowledge.Checklist {
		var how []string
		if cov.Static && staticItems[it.ID] {
			how = append(how, "static rules")
		}
		if cov.Reviewed && it.Kind != knowledge.Dynamic && !skip[it.ID] {
			how = append(how, "code review")
		}
		if cov.Dynamic[it.ID] {
			how = append(how, "dynamic tests")
		}
		c := strings.Join(how, ", ")
		if c == "" {
			c = "not checked"
			if it.Kind == knowledge.Dynamic {
				c = "not checked (needs gunter dynamic)"
			}
		}
		r.Checklist = append(r.Checklist, ItemStatus{ID: it.ID, Title: it.Title, Kind: string(it.Kind), Coverage: c, Open: perItem[it.ID]})
	}
	return r
}

// JSON encodes the report.
func (r *Report) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	return append(b, '\n'), err
}

// Markdown renders the report for people and for the CLI session.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Gunter security report: %s\n\n", r.Name)
	fmt.Fprintf(&b, "**Grade: %s**  \n", r.Grade)
	fmt.Fprintf(&b, "Generated %s", r.Generated.Format("2006-01-02 15:04 UTC"))
	if r.Commit != "" {
		fmt.Fprintf(&b, " at commit `%.12s`", r.Commit)
	}
	b.WriteString("\n\n")
	b.WriteString("| Critical | High | Medium | Low | Info |\n|---|---|---|---|---|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n", r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"])
	b.WriteString("Grade: F = any critical or 4+ high; D = 2–3 high; C = 1 high or 6+ medium; B = some medium; A = only low or none. Reliability items do not count.\n\n")
	if len(r.FixedNow) > 0 {
		fmt.Fprintf(&b, "Fixed since the last scan: %d.\n\n", len(r.FixedNow))
	}
	if len(r.Findings) == 0 {
		b.WriteString("No open findings.\n\n")
	}
	bySev := map[string][]findings.Finding{}
	for _, f := range r.Findings {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}
	for _, sev := range findings.Severities {
		fs := bySev[sev]
		if len(fs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", strings.ToUpper(sev[:1])+sev[1:], len(fs))
		for _, f := range fs {
			tags := []string{f.Checklist, "`" + f.ID + "`", f.Source}
			if f.NeedsReview {
				tags = append(tags, "needs review")
			}
			if f.Reliability {
				tags = append(tags, "reliability")
			}
			fmt.Fprintf(&b, "### %s\n\n%s\n\n", f.Title, strings.Join(nonEmpty(tags), " · "))
			fmt.Fprintf(&b, "- **What:** %s\n- **Why it matters:** %s\n- **Evidence:** %s\n", oneLine(f.What), oneLine(f.Why), oneLine(f.Evidence))
			fmt.Fprintf(&b, "- **How to fix:**\n\n```\n%s\n```\n\n", strings.TrimSpace(f.Fix))
		}
	}
	b.WriteString("## Checklist coverage\n\n| Item | Kind | Coverage | Open |\n|---|---|---|---|\n")
	for _, it := range r.Checklist {
		fmt.Fprintf(&b, "| %s %s | %s | %s | %d |\n", it.ID, it.Title, it.Kind, it.Coverage, it.Open)
	}
	if len(r.Tools) > 0 {
		fmt.Fprintf(&b, "\nExternal scanners: %s.\n", strings.Join(r.Tools, ", "))
	}
	if len(r.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	return b.String()
}

func nonEmpty(s []string) []string {
	var out []string
	for _, x := range s {
		if x != "" && x != "``" {
			out = append(out, x)
		}
	}
	return out
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// SortedIDs is a helper for stable output.
func SortedIDs(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
