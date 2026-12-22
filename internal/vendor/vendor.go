// Package vendor is the SaaS vendor due diligence (Phase 6): the checklist,
// the assessment a CLI session fills in with public evidence, the rules
// that keep it honest (no evidence = not verified; a certification is never
// reported without a source; the vendor's own site is only a claim), and
// the report.
package vendor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/detect"
)

// Item is one checklist entry.
type Item struct {
	ID            string
	Section       string
	Title         string
	Certification bool
}

// Checklist is the due diligence checklist.
var Checklist = []Item{
	{"VD-01", "Reputation", "Reputation and time in the market", false},
	{"VD-02", "Reputation", "Incident history", false},
	{"VD-03", "Certifications", "ISO 27001", true},
	{"VD-04", "Certifications", "SOC 2", true},
	{"VD-05", "Certifications", "GDPR", true},
	{"VD-06", "Certifications", "HIPAA (when applicable)", true},
	{"VD-07", "Security documentation", "Security documentation and architecture", false},
	{"VD-08", "Security documentation", "Encryption in transit", false},
	{"VD-09", "Security documentation", "Encryption at rest", false},
	{"VD-10", "Security documentation", "Access control", false},
	{"VD-11", "Security documentation", "Data storage", false},
	{"VD-12", "Operations", "Backup and recovery", false},
	{"VD-13", "Operations", "Monitoring", false},
	{"VD-14", "Operations", "Incident response", false},
	{"VD-15", "Contract", "Liability for incidents", false},
	{"VD-16", "Contract", "Audit rights", false},
	{"VD-17", "Contract", "Privacy", false},
	{"VD-18", "Contract", "Termination and data migration", false},
	{"VD-19", "Continuous validation", "KPIs and SLAs", false},
	{"VD-20", "Continuous validation", "Review frequency", false},
	{"VD-21", "Continuous validation", "Incident channel", false},
	{"VD-22", "Continuous validation", "Contingency plan", false},
}

func itemByID(id string) (Item, bool) {
	for _, it := range Checklist {
		if it.ID == id {
			return it, true
		}
	}
	return Item{}, false
}

// Statuses.
const (
	Verified      = "verified"
	Partial       = "partial"
	Concern       = "concern"
	NotVerified   = "not_verified"
	NotApplicable = "not_applicable"
)

// Evidence is a public source.
type Evidence struct {
	URL      string `json:"url"`
	Quote    string `json:"quote"`
	Accessed string `json:"accessed"`
	// Independent is computed: the source is not the vendor's own site.
	Independent bool `json:"independent"`
}

// Answer is the state of one item.
type Answer struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Section  string     `json:"section"`
	Status   string     `json:"status"`
	Summary  string     `json:"summary,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty"`
	// SelfAttested: the only evidence is the vendor's own site.
	SelfAttested bool `json:"self_attested,omitempty"`
	// Notes added by Gunter's checks (downgrades, warnings).
	Notes []string `json:"notes,omitempty"`
}

// Assessment is one vendor.
type Assessment struct {
	Format  string    `json:"format"`
	Slug    string    `json:"slug"`
	Vendor  string    `json:"vendor"`
	Domain  string    `json:"domain"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
	Items   []Answer  `json:"items"`
}

// Format of assessments and imports.
const Format = "gunter-vendor/1"

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// Slug derives a file-safe id from a vendor name.
func Slug(name string) string {
	s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

var domainRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// New starts an assessment with every item not verified.
func New(name, domain string, now time.Time) (*Assessment, error) {
	slug := Slug(name)
	if slug == "" {
		return nil, errors.New("vendor name required")
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !domainRe.MatchString(domain) {
		return nil, fmt.Errorf("invalid vendor domain %q", domain)
	}
	a := &Assessment{Format: Format, Slug: slug, Vendor: clean(name, 120), Domain: domain, Created: now, Updated: now}
	for _, it := range Checklist {
		a.Items = append(a.Items, Answer{ID: it.ID, Title: it.Title, Section: it.Section, Status: NotVerified})
	}
	return a, nil
}

func clean(s string, max int) string {
	s, _ = detect.Redact(strings.TrimSpace(s))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// publicURL accepts only https links to public hosts.
func publicURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("evidence must be a public https link")
	}
	h := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(h); ip != nil {
		return nil, errors.New("evidence must be a public site, not an IP address")
	}
	if h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || !strings.Contains(h, ".") {
		return nil, errors.New("evidence must be a public site")
	}
	return u, nil
}

func ownSite(host, domain string) bool {
	host = strings.ToLower(host)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

type importFile struct {
	Format string `json:"format"`
	Vendor string `json:"vendor"`
	Domain string `json:"domain"`
	Items  []struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		Summary  string `json:"summary"`
		Evidence []struct {
			URL      string `json:"url"`
			Quote    string `json:"quote"`
			Accessed string `json:"accessed"`
		} `json:"evidence"`
	} `json:"items"`
}

// Import merges what the CLI session found. Items not in the file keep
// their state. Every rule is applied here, so the stored assessment can
// never claim more than its evidence supports.
func (a *Assessment) Import(b []byte, now time.Time) ([]string, error) {
	var f importFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("vendor import: %w", err)
	}
	if f.Format != Format {
		return nil, fmt.Errorf("vendor import: format must be %q", Format)
	}
	if f.Domain != "" && !strings.EqualFold(f.Domain, a.Domain) {
		return nil, fmt.Errorf("vendor import is for %s, not %s", f.Domain, a.Domain)
	}
	var warnings []string
	for _, in := range f.Items {
		it, ok := itemByID(in.ID)
		if !ok {
			return nil, fmt.Errorf("unknown item %q", in.ID)
		}
		ans := Answer{ID: it.ID, Title: it.Title, Section: it.Section, Status: in.Status, Summary: clean(in.Summary, 1000)}
		switch in.Status {
		case Verified, Partial, Concern, NotVerified, NotApplicable:
		default:
			return nil, fmt.Errorf("%s: unknown status %q", in.ID, in.Status)
		}
		for _, e := range in.Evidence {
			u, err := publicURL(e.URL)
			if err != nil {
				ans.Notes = append(ans.Notes, "evidence dropped: "+err.Error())
				continue
			}
			acc := strings.TrimSpace(e.Accessed)
			if _, err := time.Parse("2006-01-02", acc); err != nil {
				acc = now.Format("2006-01-02")
			}
			ans.Evidence = append(ans.Evidence, Evidence{URL: u.String(), Quote: clean(e.Quote, 500), Accessed: acc, Independent: !ownSite(u.Hostname(), a.Domain)})
		}
		needsEvidence := ans.Status == Verified || ans.Status == Partial || ans.Status == Concern
		if needsEvidence && len(ans.Evidence) == 0 {
			ans.Notes = append(ans.Notes, "marked "+ans.Status+" without public evidence: downgraded to not verified")
			warnings = append(warnings, it.ID+": no evidence, kept as not verified")
			ans.Status = NotVerified
		}
		if ans.Status == NotApplicable && ans.Summary == "" {
			return nil, fmt.Errorf("%s: not_applicable needs a reason in summary", it.ID)
		}
		if needsEvidence && len(ans.Evidence) > 0 {
			indep := false
			for _, e := range ans.Evidence {
				indep = indep || e.Independent
			}
			ans.SelfAttested = !indep
			if it.Certification && ans.Status == Verified && !indep {
				ans.Notes = append(ans.Notes, "only the vendor's own site says so: reported as claimed by the vendor, not as an independent confirmation")
			}
		}
		for i := range a.Items {
			if a.Items[i].ID == it.ID {
				a.Items[i] = ans
			}
		}
	}
	a.Updated = now
	return warnings, nil
}

// Summary counts statuses.
type Summary struct {
	Counts   map[string]int `json:"counts"`
	Coverage float64        `json:"coverage"` // share of applicable items with evidence
	Concerns []string       `json:"concerns"`
	Missing  []string       `json:"not_verified"`
}

// Summarize computes the summary.
func (a *Assessment) Summarize() Summary {
	s := Summary{Counts: map[string]int{}, Concerns: []string{}, Missing: []string{}}
	applicable, evidenced := 0, 0
	for _, it := range a.Items {
		s.Counts[it.Status]++
		if it.Status == NotApplicable {
			continue
		}
		applicable++
		if it.Status == Verified || it.Status == Partial || it.Status == Concern {
			evidenced++
		}
		switch it.Status {
		case Concern:
			s.Concerns = append(s.Concerns, it.ID+" "+it.Title)
		case NotVerified:
			s.Missing = append(s.Missing, it.ID+" "+it.Title)
		}
	}
	if applicable > 0 {
		s.Coverage = float64(int(float64(evidenced)/float64(applicable)*1000+0.5)) / 10
	}
	return s
}

// statusLabel is the wording of the report. Certifications only read as
// held when an independent source confirms them.
func statusLabel(it Item, a Answer) string {
	switch a.Status {
	case Verified:
		if it.Certification && a.SelfAttested {
			return "Claimed by the vendor (not independently confirmed)"
		}
		if a.SelfAttested {
			return "Verified (vendor's own documentation)"
		}
		return "Verified"
	case Partial:
		return "Partly verified"
	case Concern:
		return "Concern"
	case NotApplicable:
		return "Not applicable"
	}
	return "Not verified"
}

// Markdown renders the report.
func (a *Assessment) Markdown() string {
	var b strings.Builder
	s := a.Summarize()
	fmt.Fprintf(&b, "# Vendor due diligence: %s (%s)\n\n", a.Vendor, a.Domain)
	fmt.Fprintf(&b, "Updated %s. Evidence for %.0f%% of the applicable items.\n\n", a.Updated.Format("2006-01-02"), s.Coverage)
	fmt.Fprintf(&b, "| Verified | Partly | Concerns | Not verified | Not applicable |\n|---|---|---|---|---|\n| %d | %d | %d | %d | %d |\n\n",
		s.Counts[Verified], s.Counts[Partial], s.Counts[Concern], s.Counts[NotVerified], s.Counts[NotApplicable])
	b.WriteString("Only public evidence counts. \"Not verified\" means no public source was found, not that the control is missing. Certifications are never reported as held without a source; a claim on the vendor's own site is shown as a claim.\n\n")
	if len(s.Concerns) > 0 {
		b.WriteString("**Concerns:** " + strings.Join(s.Concerns, "; ") + "\n\n")
	}
	section := ""
	for _, ans := range a.Items {
		it, _ := itemByID(ans.ID)
		if it.Section != section {
			section = it.Section
			fmt.Fprintf(&b, "## %s\n\n", section)
		}
		fmt.Fprintf(&b, "### %s %s: %s\n\n", ans.ID, ans.Title, statusLabel(it, ans))
		if ans.Summary != "" {
			fmt.Fprintf(&b, "%s\n\n", ans.Summary)
		}
		for _, e := range ans.Evidence {
			src := "independent source"
			if !e.Independent {
				src = "vendor's own site"
			}
			fmt.Fprintf(&b, "- <%s> (%s, read %s)", e.URL, src, e.Accessed)
			if e.Quote != "" {
				fmt.Fprintf(&b, ": \"%s\"", e.Quote)
			}
			b.WriteString("\n")
		}
		for _, n := range ans.Notes {
			fmt.Fprintf(&b, "- *Gunter: %s*\n", n)
		}
		if len(ans.Evidence) > 0 || len(ans.Notes) > 0 {
			b.WriteString("\n")
		}
	}
	return b.String()
}

// Prompt is what the CLI session gets: the knowledge pack, the current
// state and the items still to check.
func (a *Assessment) Prompt(pack string) string {
	var b strings.Builder
	b.WriteString(pack)
	fmt.Fprintf(&b, "\n---\n\n# This assessment\n\nVendor: %s. Domain: %s (pages on this domain count as the vendor's own claims). Id: %s.\n\n", a.Vendor, a.Domain, a.Slug)
	b.WriteString("Items still without evidence:\n\n")
	n := 0
	for _, it := range a.Items {
		if it.Status == NotVerified {
			fmt.Fprintf(&b, "- %s %s (%s)\n", it.ID, it.Title, it.Section)
			n++
		}
	}
	if n == 0 {
		b.WriteString("- none: review the concerns and refresh old evidence.\n")
	}
	fmt.Fprintf(&b, "\nWhen done: `gunter vendor import %s FILE`.\n", a.Slug)
	return b.String()
}
