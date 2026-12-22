package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/knowledge"
)

// ReviewFormat is the format the CLI session writes (see the
// audit-review knowledge pack).
const ReviewFormat = "gunter-review/1"

// Review is a parsed guided review.
type Review struct {
	Reviewer   string
	Findings   []findings.Finding
	Dismissed  map[string]string // finding id -> reason
	NotChecked []string
}

type reviewFile struct {
	Format   string `json:"format"`
	Reviewer string `json:"reviewer"`
	Findings []struct {
		Checklist string `json:"checklist"`
		Title     string `json:"title"`
		Severity  string `json:"severity"`
		File      string `json:"file"`
		Line      int    `json:"line"`
		What      string `json:"what"`
		Why       string `json:"why"`
		Evidence  string `json:"evidence"`
		Fix       string `json:"fix"`
	} `json:"findings"`
	Dismissed []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	} `json:"dismissed"`
	NotChecked []string `json:"not_checked"`
}

// clean redacts secrets and bounds a text written by the session.
func clean(s string, max int) string {
	s, _ = detect.Redact(strings.TrimSpace(s))
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// ParseReview validates a review. Every text is redacted: a session that
// copied a secret into its review does not get it stored.
func ParseReview(b []byte) (*Review, error) {
	var rf reviewFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("review: %w", err)
	}
	if rf.Format != ReviewFormat {
		return nil, fmt.Errorf("review: format must be %q", ReviewFormat)
	}
	r := &Review{Reviewer: clean(rf.Reviewer, 80), Dismissed: map[string]string{}}
	for i, f := range rf.Findings {
		where := fmt.Sprintf("review finding %d", i)
		if _, ok := knowledge.ItemByID(f.Checklist); !ok {
			return nil, fmt.Errorf("%s: unknown checklist item %q", where, f.Checklist)
		}
		if !findings.ValidSeverity(f.Severity) {
			return nil, fmt.Errorf("%s: invalid severity %q", where, f.Severity)
		}
		if strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.What) == "" || strings.TrimSpace(f.Why) == "" ||
			strings.TrimSpace(f.Evidence) == "" || strings.TrimSpace(f.Fix) == "" {
			return nil, fmt.Errorf("%s: title, what, why, evidence and fix are required", where)
		}
		if strings.Contains(f.File, "..") || strings.HasPrefix(f.File, "/") {
			return nil, fmt.Errorf("%s: file must be relative to the project", where)
		}
		it, _ := knowledge.ItemByID(f.Checklist)
		file := clean(f.File, 300)
		title := clean(f.Title, 200)
		r.Findings = append(r.Findings, findings.Finding{
			ID:        findings.Fingerprint("review", f.Checklist, file, strings.ToLower(title)),
			Checklist: f.Checklist, Rule: "review", Title: title, Severity: f.Severity, Reliability: it.Reliability,
			Source: findings.SourceReview, File: file, Line: f.Line,
			What: clean(f.What, 1000), Why: clean(f.Why, 400), Evidence: clean(f.Evidence, 1000), Fix: clean(f.Fix, 4000),
		})
	}
	for _, d := range rf.Dismissed {
		if d.ID == "" {
			return nil, errors.New("review: dismissed entry without id")
		}
		r.Dismissed[d.ID] = clean(d.Reason, 300)
	}
	for _, id := range rf.NotChecked {
		if _, ok := knowledge.ItemByID(id); !ok {
			return nil, fmt.Errorf("review: unknown checklist item %q in not_checked", id)
		}
		r.NotChecked = append(r.NotChecked, id)
	}
	return r, nil
}
