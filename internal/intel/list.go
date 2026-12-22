// Package intel is Gunter Intel: the signed list of known-malicious MCP
// servers, packages, tool definitions and patterns (Phase 2). The list is
// data under CC BY 4.0, published by Saltbe in a public repository. Gunter
// downloads it, verifies the minisign (Ed25519) signature against keys it
// already trusts, refuses downgrades, keeps a local copy for offline use and
// checks it when an MCP server connects and when tools are listed.
package intel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Format is the only list format this version understands.
const Format = "gunter-intel/1"

// Entry types.
const (
	TypeMCPServer = "mcp_server" // indicator: server name, package or host
	TypePackage   = "package"    // indicator: "ECOSYSTEM:NAME", optional versions
	TypeToolHash  = "tool_hash"  // indicator: definition hash "sha256:HEX"
	TypePattern   = "pattern"    // indicator: RE2 regular expression
)

// Severities, most severe first.
var Severities = []string{"critical", "high", "medium", "low"}

// Entry is one known threat.
type Entry struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	Indicator   string   `json:"indicator"`
	Versions    []string `json:"versions,omitempty"` // packages only; empty = every version
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Source      string   `json:"source"` // public evidence (URL)
	Date        string   `json:"date"`   // YYYY-MM-DD, when it was published
	Exploited   bool     `json:"exploited,omitempty"`
}

// Blocks reports whether a match on this entry blocks (critical or high).
func (e Entry) Blocks() bool { return e.Severity == "critical" || e.Severity == "high" }

// List is a release of the list.
type List struct {
	Format    string    `json:"format"`
	Channel   string    `json:"channel"` // "free" or "realtime"
	Version   int64     `json:"version"` // grows with every release
	Generated time.Time `json:"generated"`
	License   string    `json:"license"`
	Entries   []Entry   `json:"entries"`
}

var idRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{4}-[0-9]{4,}$`)
var hashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Parse decodes and validates a list. Unknown fields are rejected so a
// format change cannot be half-understood.
func Parse(b []byte) (*List, error) {
	var l List
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("intel list: %w", err)
	}
	return &l, l.Validate()
}

// Validate checks every entry.
func (l *List) Validate() error {
	if l.Format != Format {
		return fmt.Errorf("intel list: unsupported format %q", l.Format)
	}
	if l.Channel != "free" && l.Channel != "realtime" {
		return fmt.Errorf("intel list: unknown channel %q", l.Channel)
	}
	if l.Version <= 0 {
		return errors.New("intel list: version must be positive")
	}
	seen := map[string]bool{}
	for i, e := range l.Entries {
		where := fmt.Sprintf("intel entry %d (%s)", i, e.ID)
		if !idRe.MatchString(e.ID) {
			return fmt.Errorf("%s: invalid id", where)
		}
		if seen[e.ID] {
			return fmt.Errorf("%s: duplicate id", where)
		}
		seen[e.ID] = true
		if !validSeverity(e.Severity) {
			return fmt.Errorf("%s: invalid severity", where)
		}
		if _, err := time.Parse("2006-01-02", e.Date); err != nil {
			return fmt.Errorf("%s: invalid date", where)
		}
		if strings.TrimSpace(e.Description) == "" || strings.TrimSpace(e.Source) == "" {
			return fmt.Errorf("%s: description and source (evidence) are required", where)
		}
		ind := strings.TrimSpace(e.Indicator)
		if ind == "" || len(ind) > 512 {
			return fmt.Errorf("%s: invalid indicator", where)
		}
		switch e.Type {
		case TypeMCPServer:
		case TypePackage:
			eco, name, ok := strings.Cut(ind, ":")
			if !ok || eco == "" || name == "" {
				return fmt.Errorf("%s: package indicator must be ECOSYSTEM:NAME", where)
			}
		case TypeToolHash:
			if !hashRe.MatchString(ind) {
				return fmt.Errorf("%s: tool_hash indicator must be sha256:HEX", where)
			}
		case TypePattern:
			if _, err := regexp.Compile(ind); err != nil {
				return fmt.Errorf("%s: invalid pattern: %v", where, err)
			}
		default:
			return fmt.Errorf("%s: unknown type %q", where, e.Type)
		}
		if len(e.Versions) > 0 && e.Type != TypePackage {
			return fmt.Errorf("%s: versions only apply to packages", where)
		}
	}
	return nil
}

func validSeverity(s string) bool {
	for _, v := range Severities {
		if s == v {
			return true
		}
	}
	return false
}

// FreeChannel builds the free channel from the full list at time now:
// critical and actively exploited threats go out at once, everything else
// 30 days after its date. Both channels use the same format and signature.
func FreeChannel(full *List, now time.Time) *List {
	out := *full
	out.Channel = "free"
	out.Entries = nil
	cut := now.AddDate(0, 0, -30)
	for _, e := range full.Entries {
		d, _ := time.Parse("2006-01-02", e.Date)
		if e.Severity == "critical" || e.Exploited || !d.After(cut) {
			out.Entries = append(out.Entries, e)
		}
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].ID < out.Entries[j].ID })
	return &out
}

// Marshal encodes a list the way it is published (indented, newline).
func Marshal(l *List) ([]byte, error) {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
