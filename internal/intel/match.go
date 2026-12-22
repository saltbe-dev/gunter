package intel

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// Identity describes an MCP server as Gunter sees it.
type Identity struct {
	Name    string   // serverInfo.name from initialize
	Version string   // serverInfo.version
	Command []string // stdio: the command line Gunter starts
	URL     string   // HTTP: the upstream URL
}

// Index is a list prepared for lookups. A nil *Index matches nothing.
type Index struct {
	List     *List
	servers  map[string][]Entry
	packages map[string][]Entry // "eco:name"
	tools    map[string][]Entry
	patterns []compiled
}

type compiled struct {
	re *regexp.Regexp
	e  Entry
}

// NewIndex builds an index; l must be valid.
func NewIndex(l *List) *Index {
	ix := &Index{List: l, servers: map[string][]Entry{}, packages: map[string][]Entry{}, tools: map[string][]Entry{}}
	for _, e := range l.Entries {
		ind := strings.ToLower(strings.TrimSpace(e.Indicator))
		switch e.Type {
		case TypeMCPServer:
			ix.servers[ind] = append(ix.servers[ind], e)
		case TypePackage:
			ix.packages[ind] = append(ix.packages[ind], e)
		case TypeToolHash:
			ix.tools[ind] = append(ix.tools[ind], e)
		case TypePattern:
			if re, err := regexp.Compile(e.Indicator); err == nil {
				ix.patterns = append(ix.patterns, compiled{re, e})
			}
		}
	}
	return ix
}

// stripVersion turns "@scope/pkg@1.2.3" or "pkg==1.0" into the bare name.
func stripVersion(s string) string {
	if i := strings.Index(s, "=="); i > 0 {
		return s[:i]
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		return s[:i]
	}
	return s
}

// candidates are the names an identity is known by.
func (id Identity) candidates() []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	add(id.Name)
	if id.Name != "" && id.Version != "" {
		add(id.Name + "@" + id.Version)
	}
	for i, a := range id.Command {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if i == 0 {
			add(filepath.Base(a))
			continue
		}
		add(a)
		add(stripVersion(a))
	}
	if u, err := url.Parse(id.URL); err == nil && u.Host != "" {
		add(u.Hostname())
		add(u.Host + u.Path)
	}
	return out
}

// MatchServer returns the entries that list this server.
func (ix *Index) MatchServer(id Identity) []Entry {
	if ix == nil {
		return nil
	}
	var out []Entry
	seen := map[string]bool{}
	for _, c := range id.candidates() {
		for _, e := range ix.servers[c] {
			if !seen[e.ID] {
				seen[e.ID] = true
				out = append(out, e)
			}
		}
	}
	// A server started from a listed package (npx -y evil-pkg) is listed too.
	for i, a := range id.Command {
		if i == 0 || strings.HasPrefix(a, "-") {
			continue
		}
		name, ver := a, ""
		if j := strings.LastIndex(a, "@"); j > 0 {
			name, ver = a[:j], a[j+1:]
		}
		for _, eco := range []string{"npm", "pypi"} {
			for _, e := range ix.MatchPackage(eco, name, ver) {
				if !seen[e.ID] {
					seen[e.ID] = true
					out = append(out, e)
				}
			}
		}
	}
	return out
}

// MatchPackage returns entries for a package version ("" = unknown version,
// which matches every listed version).
func (ix *Index) MatchPackage(ecosystem, name, version string) []Entry {
	if ix == nil {
		return nil
	}
	var out []Entry
	for _, e := range ix.packages[strings.ToLower(ecosystem+":"+name)] {
		if len(e.Versions) == 0 || version == "" {
			out = append(out, e)
			continue
		}
		for _, v := range e.Versions {
			if v == version {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// MatchTool returns entries for a tool definition: its hash, and patterns
// found in any of its texts.
func (ix *Index) MatchTool(hash string, texts []string) []Entry {
	if ix == nil {
		return nil
	}
	out := append([]Entry(nil), ix.tools[strings.ToLower(hash)]...)
	return append(out, ix.MatchText(texts)...)
}

// MatchText returns pattern entries found in any of texts.
func (ix *Index) MatchText(texts []string) []Entry {
	if ix == nil {
		return nil
	}
	var out []Entry
	for _, p := range ix.patterns {
		for _, t := range texts {
			if p.re.MatchString(t) {
				out = append(out, p.e)
				break
			}
		}
	}
	return out
}
