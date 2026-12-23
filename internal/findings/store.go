package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Status of a tracked finding.
const (
	StatusOpen          = "open"
	StatusFixed         = "fixed"
	StatusFalsePositive = "false_positive"
)

// Tracked is a finding with its history.
type Tracked struct {
	Finding
	Status      string    `json:"status"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	FixedAt     time.Time `json:"fixed_at,omitempty"`
	FixedCommit string    `json:"fixed_commit,omitempty"`
	FixedBy     string    `json:"fixed_by,omitempty"` // "rescan", "fix-session", a user
	Reopened    int       `json:"reopened,omitempty"`
	Note        string    `json:"note,omitempty"`
}

// ScanRecord is one scan in a project's history.
type ScanRecord struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"` // static, review, dynamic, pentest
	Scope    string         `json:"scope,omitempty"`
	Time     time.Time      `json:"time"`
	Commit   string         `json:"commit,omitempty"`
	Grade    string         `json:"grade"` // of all open findings after this scan
	Counts   map[string]int `json:"counts"`
	Found    int            `json:"found"`
	New      int            `json:"new"`
	Fixed    int            `json:"fixed"`
	Reopened int            `json:"reopened"`
}

// Project holds the findings of one project.
type Project struct {
	Version  int                 `json:"version"`
	ID       string              `json:"id"`
	Name     string              `json:"name"`
	Path     string              `json:"path"`
	Findings map[string]*Tracked `json:"findings"`
	Scans    []ScanRecord        `json:"scans"`
	Coverage Coverage            `json:"coverage"`
	// FixMode is "find" (default) or "fix": find + open fix sessions.
	FixMode string `json:"fix_mode,omitempty"`
	// Lessons is the project memory of past fixes.
	Lessons []Lesson `json:"lessons,omitempty"`
}

// Lesson is what was learned from one fix.
type Lesson struct {
	Time      time.Time `json:"time"`
	Rule      string    `json:"rule"`
	Checklist string    `json:"checklist,omitempty"`
	File      string    `json:"file,omitempty"`
	Text      string    `json:"text"`
	Job       string    `json:"job,omitempty"`
}

// Coverage records what has been checked in a project.
type Coverage struct {
	Static     time.Time `json:"static,omitempty"`
	Review     time.Time `json:"review,omitempty"`
	NotChecked []string  `json:"not_checked,omitempty"` // from the last review
	// Dynamic maps checklist items to the last dynamic test of them.
	Dynamic map[string]time.Time `json:"dynamic,omitempty"`
}

// Store keeps projects in Dir, one JSON file each.
type Store struct{ Dir string }

var projectIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,80}$`)

// ProjectID derives a stable id from the project's absolute path.
func ProjectID(abs string) string {
	h := sha256.Sum256([]byte(filepath.Clean(abs)))
	name := strings.ToLower(filepath.Base(abs))
	name = regexp.MustCompile(`[^a-z0-9._-]+`).ReplaceAllString(name, "-")
	name = strings.Trim(name, "-.")
	if len(name) > 40 {
		name = name[:40]
	}
	if name == "" {
		name = "project"
	}
	return name + "-" + hex.EncodeToString(h[:4])
}

func (s *Store) path(id string) (string, error) {
	if !projectIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid project id %q", id)
	}
	return filepath.Join(s.Dir, id+".json"), nil
}

// Load returns a project, or a new empty one.
func (s *Store) Load(id string) (*Project, error) {
	p, err := s.path(id)
	if err != nil {
		return nil, err
	}
	b, err := fsutil.ReadFileLimit(p, 64<<20)
	if errors.Is(err, os.ErrNotExist) {
		return &Project{Version: 1, ID: id, Findings: map[string]*Tracked{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var pr Project
	if err := json.Unmarshal(b, &pr); err != nil {
		return nil, fmt.Errorf("project %s: %w", id, err)
	}
	if pr.Findings == nil {
		pr.Findings = map[string]*Tracked{}
	}
	return &pr, nil
}

// Save writes a project.
func (s *Store) Save(p *Project) error {
	path, err := s.path(p.ID)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, b)
}

// List returns all project ids.
func (s *Store) List() ([]string, error) {
	ents, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && projectIDRe.MatchString(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Scan describes a scan to record.
type Scan struct {
	Kind string // static, review, dynamic, pentest
	// Scope limits which open findings this scan can close: only findings
	// whose Source is in Sources (and, if Targets is set, whose Target has
	// one of those prefixes; if Rules is set, whose Rule is in it).
	Sources []string
	// Tools names the external scanners that ran: with SourceTool, each
	// closes only its own findings.
	Tools   []string
	Targets []string
	Rules   []string
	Scope   string
	Commit  string
	Time    time.Time
}

func (sc *Scan) covers(f *Finding) bool {
	ok := false
	for _, s := range sc.Sources {
		if f.Source == s {
			ok = true
		}
	}
	if !ok || f.Source == SourceTool && !slices.Contains(sc.Tools, f.Tool) {
		return false
	}
	if len(sc.Targets) > 0 {
		hit := false
		for _, t := range sc.Targets {
			if strings.HasPrefix(f.Target, t) {
				hit = true
			}
		}
		if !hit {
			return false
		}
	}
	if len(sc.Rules) > 0 {
		hit := false
		for _, r := range sc.Rules {
			if f.Rule == r {
				hit = true
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// Record merges the findings of a scan: new ones open, known ones are
// updated (and reopened if they had been fixed), open ones in the scan's
// scope that were not found again are closed as fixed. False positives stay
// false positives.
func (p *Project) Record(sc Scan, found []Finding) ScanRecord {
	now := sc.Time
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec := ScanRecord{ID: Fingerprint(sc.Kind, sc.Scope, now.String()), Kind: sc.Kind, Scope: sc.Scope, Time: now, Commit: sc.Commit, Found: len(found)}
	seen := map[string]bool{}
	for _, f := range found {
		seen[f.ID] = true
		t, ok := p.Findings[f.ID]
		if !ok {
			p.Findings[f.ID] = &Tracked{Finding: f, Status: StatusOpen, FirstSeen: now, LastSeen: now}
			rec.New++
			continue
		}
		t.Finding = f
		t.LastSeen = now
		if t.Status == StatusFixed {
			t.Status, t.FixedAt, t.FixedCommit, t.FixedBy = StatusOpen, time.Time{}, "", ""
			t.Reopened++
			rec.Reopened++
		}
	}
	for id, t := range p.Findings {
		if seen[id] || t.Status != StatusOpen || !sc.covers(&t.Finding) {
			continue
		}
		t.Status, t.FixedAt, t.FixedCommit, t.FixedBy = StatusFixed, now, sc.Commit, "rescan"
		rec.Fixed++
	}
	open := p.Open()
	rec.Grade = Grade(open)
	rec.Counts = Counts(open)
	p.Scans = append(p.Scans, rec)
	return rec
}

// Open returns the open findings, sorted.
func (p *Project) Open() []Finding {
	var out []Finding
	for _, t := range p.Findings {
		if t.Status == StatusOpen {
			out = append(out, t.Finding)
		}
	}
	Sort(out)
	return out
}

// Mark sets a finding's status by hand (false positive, fixed, open).
func (p *Project) Mark(id, status, by, note string, now time.Time) error {
	t, ok := p.Findings[id]
	if !ok {
		return fmt.Errorf("unknown finding %s", id)
	}
	switch status {
	case StatusFalsePositive, StatusOpen:
		t.Status, t.FixedAt, t.FixedBy = status, time.Time{}, ""
	case StatusFixed:
		t.Status, t.FixedAt, t.FixedBy = StatusFixed, now, by
	default:
		return fmt.Errorf("unknown status %q", status)
	}
	if note != "" {
		t.Note = note
	}
	return nil
}

// GitHead returns the current commit of dir, or "".
func GitHead(dir string) string {
	out, err := exec.Command("git", "-C", dir, "-c", "core.fsmonitor=false", "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
