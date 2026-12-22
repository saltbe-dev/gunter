// Package findings is the common model of a security finding (static audit,
// guided review, dynamic test, pentest plugin), the A–F grade, and the
// per-project store that tracks each finding from open to fixed, which
// feeds the metrics.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Severities, most severe first. "info" never affects the grade.
var Severities = []string{"critical", "high", "medium", "low", "info"}

// SeverityRank orders severities (0 = critical).
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return len(Severities)
}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s string) bool { return SeverityRank(s) < len(Severities) }

// Sources of findings.
const (
	SourceStatic  = "static"  // Gunter's built-in scanners
	SourceDeps    = "deps"    // dependency check (OSV, Gunter Intel)
	SourceSecrets = "secrets" // secret scanner
	SourceTool    = "tool"    // external scanners (osv-scanner, gitleaks)
	SourceReview  = "review"  // the CLI session's guided review
	SourceDynamic = "dynamic" // dynamic tests
	SourcePentest = "pentest" // pentest plugins
)

// SecretRef identifies a secret without its value: masked form and a keyed
// hash (HMAC with the local key).
type SecretRef struct {
	Type      string `json:"type"`
	Masked    string `json:"masked"`
	KeyedHash string `json:"keyed_hash"`
}

// Finding is one problem.
type Finding struct {
	ID        string `json:"id"`
	Checklist string `json:"checklist,omitempty"` // GA-xx
	Rule      string `json:"rule"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	// Reliability marks reliability issues (not vulnerabilities).
	Reliability bool   `json:"reliability,omitempty"`
	Source      string `json:"source"`
	Tool        string `json:"tool,omitempty"` // scanner name for SourceTool
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Target      string `json:"target,omitempty"` // dynamic: method and URL
	What        string `json:"what"`
	Why         string `json:"why"`
	Evidence    string `json:"evidence"`
	Fix         string `json:"fix"`
	// NeedsReview marks heuristic findings a human or the CLI should confirm.
	NeedsReview bool       `json:"needs_review,omitempty"`
	Secret      *SecretRef `json:"secret,omitempty"`
	// Package fields for dependency findings.
	Package      string `json:"package,omitempty"` // ECOSYSTEM:NAME
	Version      string `json:"version,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	Advisory     string `json:"advisory,omitempty"`
}

// Fingerprint returns a stable id from the parts that identify a finding
// (not its line number, which moves when code is edited).
func Fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:8])
}

// Sort orders findings by severity, then file and line.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.ID < b.ID
	})
}

// Counts counts findings per severity.
func Counts(fs []Finding) map[string]int {
	c := map[string]int{}
	for _, f := range fs {
		c[f.Severity]++
	}
	return c
}

// Grade computes the A–F grade from open vulnerabilities (reliability
// issues and "info" do not count):
//
//	F: any critical, or 4+ high
//	D: 2–3 high
//	C: 1 high, or 6+ medium
//	B: 1–5 medium
//	A: only low or nothing
func Grade(fs []Finding) string {
	c := map[string]int{}
	for _, f := range fs {
		if !f.Reliability {
			c[f.Severity]++
		}
	}
	switch {
	case c["critical"] > 0 || c["high"] >= 4:
		return "F"
	case c["high"] >= 2:
		return "D"
	case c["high"] == 1 || c["medium"] >= 6:
		return "C"
	case c["medium"] > 0:
		return "B"
	}
	return "A"
}
