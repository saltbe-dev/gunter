// Package metrics computes the security metrics Gunter can measure from
// inside Brine (Phase 5): findings per severity, the rate of unfixed
// findings, mean time to fix, vulnerable dependencies and their age, grades
// over time, firewall statistics and coverage. Organisation metrics that
// need outside data (staff 2FA, phishing, training, compliance, incident
// cost, reputation) are out of scope.
package metrics

import (
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/audit"
	"github.com/saltbe-dev/gunter/internal/findings"
)

// SeverityStats are counts for one severity.
type SeverityStats struct {
	Open          int     `json:"open"`
	NewThisMonth  int     `json:"new_this_month"`
	Fixed         int     `json:"fixed"`
	FalsePositive int     `json:"false_positive"`
	UnfixedRate   float64 `json:"unfixed_rate"` // open / (open + fixed)
	// MeanTimeToFixSeconds over the fixed findings of this severity.
	MeanTimeToFixSeconds float64 `json:"mean_time_to_fix_seconds"`
}

// Dependency is an open vulnerable or malicious dependency.
type Dependency struct {
	Project  string  `json:"project"`
	Package  string  `json:"package"`
	Version  string  `json:"version"`
	Advisory string  `json:"advisory"`
	Severity string  `json:"severity"`
	Fixed    string  `json:"fixed_version,omitempty"`
	OpenDays float64 `json:"open_days"`
}

// GradePoint is a grade after one scan.
type GradePoint struct {
	Project string    `json:"project"`
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"`
	Grade   string    `json:"grade"`
	Open    int       `json:"open"`
}

// Firewall are the MCP firewall statistics from the log.
type Firewall struct {
	Calls          int            `json:"calls"`
	Allowed        int            `json:"allowed"`
	Blocked        int            `json:"blocked"`
	Approved       int            `json:"approved"`
	ApprovalDenied int            `json:"approval_denied"`
	ResultsMarked  int            `json:"results_marked"`
	ResultsBlocked int            `json:"results_blocked"`
	ToolsSuspended int            `json:"tools_suspended"` // definition changed
	ToolsHeld      int            `json:"tools_held"`      // new tool held for review
	IntelBlocks    int            `json:"intel_blocks"`
	FalsePositives int            `json:"false_positives"` // marked by the user
	BlockReasons   map[string]int `json:"block_reasons"`
	Since          time.Time      `json:"since,omitempty"`
}

// Coverage says where Gunter is on.
type Coverage struct {
	Projects        int `json:"projects"`          // with at least one scan
	ProjectsLast30d int `json:"projects_last_30d"` // scanned in the last 30 days
	GuardedServers  int `json:"guarded_servers"`   // MCP servers seen by the firewall
	DynamicTested   int `json:"dynamic_tested"`    // projects with dynamic tests
}

// Report is the whole panel.
type Report struct {
	Generated            time.Time                 `json:"generated"`
	Scope                string                    `json:"scope"` // "all" or a project id
	Severity             map[string]*SeverityStats `json:"severity"`
	Open                 int                       `json:"open"`
	Fixed                int                       `json:"fixed"`
	FalsePositives       int                       `json:"false_positives"`
	MeanTimeToFixSeconds float64                   `json:"mean_time_to_fix_seconds"`
	Dependencies         []Dependency              `json:"dependencies"`
	Grades               []GradePoint              `json:"grades"`
	Firewall             Firewall                  `json:"firewall"`
	Coverage             Coverage                  `json:"coverage"`
	OutOfScope           []string                  `json:"out_of_scope"`
}

// OutOfScope lists what is deliberately not measured.
var OutOfScope = []string{"staff 2FA adoption", "phishing", "training", "ISO/SOC 2 compliance", "cost per incident", "reputation"}

// Compute builds the panel from projects (all, or one) and the firewall log.
func Compute(projects []*findings.Project, logPath string, guardedServers int, now time.Time) (*Report, error) {
	r := &Report{Generated: now, Scope: "all", Severity: map[string]*SeverityStats{}, Dependencies: []Dependency{}, Grades: []GradePoint{}, OutOfScope: OutOfScope}
	if len(projects) == 1 {
		r.Scope = projects[0].ID
	}
	for _, s := range findings.Severities {
		r.Severity[s] = &SeverityStats{}
	}
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	fixDur := map[string][]time.Duration{}
	var all []time.Duration
	for _, p := range projects {
		if len(p.Scans) > 0 {
			r.Coverage.Projects++
			if now.Sub(p.Scans[len(p.Scans)-1].Time) <= 30*24*time.Hour {
				r.Coverage.ProjectsLast30d++
			}
		}
		if len(p.Coverage.Dynamic) > 0 {
			r.Coverage.DynamicTested++
		}
		for _, t := range p.Findings {
			st := r.Severity[t.Severity]
			if st == nil {
				continue
			}
			switch t.Status {
			case findings.StatusOpen:
				st.Open++
				r.Open++
				if !t.FirstSeen.Before(monthStart) {
					st.NewThisMonth++
				}
				if t.Rule == "vulnerable-dependency" || t.Rule == "intel-package" {
					r.Dependencies = append(r.Dependencies, Dependency{Project: p.ID, Package: t.Package, Version: t.Version,
						Advisory: t.Advisory, Severity: t.Severity, Fixed: t.FixedVersion, OpenDays: round(now.Sub(t.FirstSeen).Hours() / 24)})
				}
			case findings.StatusFixed:
				st.Fixed++
				r.Fixed++
				if !t.FixedAt.IsZero() && t.FixedAt.After(t.FirstSeen) {
					d := t.FixedAt.Sub(t.FirstSeen)
					fixDur[t.Severity] = append(fixDur[t.Severity], d)
					all = append(all, d)
				}
			case findings.StatusFalsePositive:
				st.FalsePositive++
				r.FalsePositives++
			}
		}
		for _, sc := range p.Scans {
			n := 0
			for _, c := range sc.Counts {
				n += c
			}
			r.Grades = append(r.Grades, GradePoint{Project: p.ID, Time: sc.Time, Kind: sc.Kind, Grade: sc.Grade, Open: n})
		}
	}
	for sev, st := range r.Severity {
		if st.Open+st.Fixed > 0 {
			st.UnfixedRate = round(float64(st.Open) / float64(st.Open+st.Fixed))
		}
		st.MeanTimeToFixSeconds = meanSeconds(fixDur[sev])
	}
	r.MeanTimeToFixSeconds = meanSeconds(all)
	sort.Slice(r.Grades, func(i, j int) bool { return r.Grades[i].Time.Before(r.Grades[j].Time) })
	sort.Slice(r.Dependencies, func(i, j int) bool {
		a, b := r.Dependencies[i], r.Dependencies[j]
		if findings.SeverityRank(a.Severity) != findings.SeverityRank(b.Severity) {
			return findings.SeverityRank(a.Severity) < findings.SeverityRank(b.Severity)
		}
		return a.OpenDays > b.OpenDays
	})
	r.Coverage.GuardedServers = guardedServers
	fw, err := firewall(logPath)
	if err != nil {
		return nil, err
	}
	r.Firewall = fw
	return r, nil
}

func meanSeconds(ds []time.Duration) float64 {
	if len(ds) == 0 {
		return 0
	}
	var sum time.Duration
	for _, d := range ds {
		sum += d
	}
	return round(sum.Seconds() / float64(len(ds)))
}

func round(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

func firewall(logPath string) (Firewall, error) {
	fw := Firewall{BlockReasons: map[string]int{}}
	err := audit.ReadAll(logPath, func(e audit.Entry) {
		if fw.Since.IsZero() || e.Time.Before(fw.Since) {
			fw.Since = e.Time
		}
		switch e.Event {
		case "call":
			fw.Calls++
			switch e.Decision {
			case "allow":
				fw.Allowed++
			case "approved":
				fw.Allowed++
				fw.Approved++
			case "deny":
				fw.Blocked++
				if e.ApprovalID != "" {
					fw.ApprovalDenied++
				}
				fw.BlockReasons[reasonKey(e.Reason)]++
			}
		case "response":
			switch e.Decision {
			case "marked":
				fw.ResultsMarked++
			case "blocked":
				fw.ResultsBlocked++
			}
		case "definition":
			switch e.Decision {
			case "changed":
				fw.ToolsSuspended++
			case "quarantined":
				fw.ToolsHeld++
			}
		case "intel":
			fw.IntelBlocks++
		case "review":
			if e.Decision == "false_positive" {
				fw.FalsePositives++
			}
		}
	})
	return fw, err
}

// reasonKey groups block reasons ("tool denied by policy", "kill switch", ...).
func reasonKey(r string) string {
	switch {
	case strings.Contains(r, "kill switch"):
		return "kill switch"
	case strings.Contains(r, "denied by policy"):
		return "policy"
	case strings.Contains(r, "timeout"):
		return "approval timeout"
	case strings.Contains(r, "denied by"):
		return "denied by a person"
	case strings.Contains(r, "Gunter Intel"):
		return "Gunter Intel"
	case strings.Contains(r, "changed"):
		return "definition changed"
	case strings.Contains(r, "review"):
		return "waiting for review"
	case strings.Contains(r, "policy unavailable"):
		return "policy unavailable"
	}
	return "other"
}
