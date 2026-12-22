package cloud

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/internal/metrics"
)

// History is everything that ever leaves for the cloud. Every field is an
// allow-listed identifier, count, date or fixed text; nothing from the
// project's files.
type History struct {
	Format    string           `json:"format"`
	Generated time.Time        `json:"generated"`
	Projects  []ProjectHistory `json:"projects"`
	Metrics   Metrics          `json:"metrics"`
}

// ProjectHistory is one project: an opaque id, no name or path.
type ProjectHistory struct {
	ID       string    `json:"id"`
	Grade    string    `json:"grade"`
	Scans    []Scan    `json:"scans"`
	Findings []Finding `json:"findings"`
}

// Scan is one scan, counts only.
type Scan struct {
	Time     time.Time      `json:"time"`
	Kind     string         `json:"kind"`
	Grade    string         `json:"grade"`
	Counts   map[string]int `json:"counts"`
	Found    int            `json:"found"`
	New      int            `json:"new"`
	Fixed    int            `json:"fixed"`
	Reopened int            `json:"reopened"`
}

// Finding is a finding without its content: no evidence, what, why, fix,
// file, line, target or secret.
type Finding struct {
	ID           string    `json:"id"`
	Rule         string    `json:"rule"`
	Checklist    string    `json:"checklist,omitempty"`
	Title        string    `json:"title"`
	Severity     string    `json:"severity"`
	Source       string    `json:"source"`
	Status       string    `json:"status"`
	FirstSeen    time.Time `json:"first_seen"`
	FixedAt      time.Time `json:"fixed_at,omitempty"`
	FixedBy      string    `json:"fixed_by,omitempty"` // rescan, fix-session or user
	Reopened     int       `json:"reopened,omitempty"`
	Package      string    `json:"package,omitempty"`
	Version      string    `json:"version,omitempty"`
	FixedVersion string    `json:"fixed_version,omitempty"`
	Advisory     string    `json:"advisory,omitempty"`
}

// Metrics are the panel numbers.
type Metrics struct {
	Open                 int                               `json:"open"`
	Fixed                int                               `json:"fixed"`
	FalsePositives       int                               `json:"false_positives"`
	MeanTimeToFixSeconds float64                           `json:"mean_time_to_fix_seconds"`
	Severity             map[string]*metrics.SeverityStats `json:"severity"`
	Firewall             Firewall                          `json:"firewall"`
	Coverage             metrics.Coverage                  `json:"coverage"`
}

// Firewall are counters only (no server or tool names).
type Firewall struct {
	Calls          int `json:"calls"`
	Allowed        int `json:"allowed"`
	Blocked        int `json:"blocked"`
	Approved       int `json:"approved"`
	ApprovalDenied int `json:"approval_denied"`
	ResultsMarked  int `json:"results_marked"`
	ResultsBlocked int `json:"results_blocked"`
	ToolsSuspended int `json:"tools_suspended"`
	ToolsHeld      int `json:"tools_held"`
	IntelBlocks    int `json:"intel_blocks"`
	FalsePositives int `json:"false_positives"`
}

// HistoryFormat versions the payload.
const HistoryFormat = "gunter-cloud/1"

var safeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/@+-]{0,199}$`)

func safe(s string) string {
	if safeIDRe.MatchString(s) {
		return s
	}
	return ""
}

// title: fixed rule titles are kept; free text written by a session (the
// guided review) is replaced by the checklist item.
func title(f findings.Finding) string {
	if f.Source == findings.SourceReview {
		return "Review finding " + f.Checklist
	}
	t, secrets := detect.Redact(f.Title)
	if len(secrets) > 0 || strings.ContainsAny(t, "`{};=<>\"'\\") {
		return f.Rule
	}
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func fixedBy(s string) string {
	switch s {
	case "", "rescan", "fix-session":
		return s
	}
	return "user"
}

// Build makes the payload from the local stores.
func Build(projects []*findings.Project, m *metrics.Report, now time.Time) *History {
	h := &History{Format: HistoryFormat, Generated: now, Projects: []ProjectHistory{}}
	for _, p := range projects {
		if len(p.Scans) == 0 {
			continue
		}
		ph := ProjectHistory{ID: safe(p.ID), Grade: p.Scans[len(p.Scans)-1].Grade, Scans: []Scan{}, Findings: []Finding{}}
		for _, s := range p.Scans {
			ph.Scans = append(ph.Scans, Scan{Time: s.Time, Kind: s.Kind, Grade: s.Grade, Counts: s.Counts, Found: s.Found, New: s.New, Fixed: s.Fixed, Reopened: s.Reopened})
		}
		for _, t := range p.Findings {
			f := Finding{ID: safe(t.ID), Rule: safe(t.Rule), Checklist: safe(t.Checklist), Title: title(t.Finding),
				Severity: safe(t.Severity), Source: safe(t.Source), Status: safe(t.Status), FirstSeen: t.FirstSeen,
				FixedAt: t.FixedAt, FixedBy: fixedBy(t.FixedBy), Reopened: t.Reopened}
			if t.Package != "" {
				f.Package, f.Version, f.FixedVersion, f.Advisory = safe(t.Package), safe(t.Version), safe(t.FixedVersion), safe(t.Advisory)
			}
			ph.Findings = append(ph.Findings, f)
		}
		sort.Slice(ph.Findings, func(i, j int) bool { return ph.Findings[i].ID < ph.Findings[j].ID })
		h.Projects = append(h.Projects, ph)
	}
	if m != nil {
		fw := m.Firewall
		h.Metrics = Metrics{Open: m.Open, Fixed: m.Fixed, FalsePositives: m.FalsePositives, MeanTimeToFixSeconds: m.MeanTimeToFixSeconds,
			Severity: m.Severity, Coverage: m.Coverage,
			Firewall: Firewall{fw.Calls, fw.Allowed, fw.Blocked, fw.Approved, fw.ApprovalDenied, fw.ResultsMarked, fw.ResultsBlocked,
				fw.ToolsSuspended, fw.ToolsHeld, fw.IntelBlocks, fw.FalsePositives}}
	}
	return h
}

// CheckPayload refuses a payload that contains anything that looks like a
// secret. It is the last check before upload.
func CheckPayload(b []byte) error {
	if _, s := detect.Redact(string(b)); len(s) > 0 {
		return errors.New("cloud payload refused: it contains something that looks like a secret (" + s[0].Type + ")")
	}
	return nil
}
