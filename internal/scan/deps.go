package scan

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Dep is one dependency found in a manifest or lockfile.
type Dep struct {
	Ecosystem string // OSV ecosystem name: npm, Go, PyPI
	Name      string
	Version   string
	File      string
	Line      int
}

var (
	goRequire = regexp.MustCompile(`^\s*(?:require\s+)?([A-Za-z0-9._~/-]+\.[A-Za-z0-9._~/-]+)\s+(v[0-9][^\s/]*)`)
	pyPin     = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.*+!_-]+)`)
	exactVer  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$`)
)

// Deps extracts dependencies from the files it understands: go.mod,
// package-lock.json (v1–v3), package.json (exact versions, only without a
// lockfile next to it) and requirements*.txt (== pins).
func Deps(files []File) []Dep {
	locks := map[string]bool{}
	for _, f := range files {
		if path.Base(f.Rel) == "package-lock.json" {
			locks[path.Dir(f.Rel)] = true
		}
	}
	var out []Dep
	for _, f := range files {
		base := path.Base(f.Rel)
		switch {
		case base == "go.mod":
			out = append(out, goMod(f)...)
		case base == "package-lock.json":
			out = append(out, npmLock(f)...)
		case base == "package.json" && !locks[path.Dir(f.Rel)]:
			out = append(out, npmManifest(f)...)
		case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
			for i, l := range strings.Split(string(f.Data), "\n") {
				if m := pyPin.FindStringSubmatch(l); m != nil {
					out = append(out, Dep{"PyPI", strings.ToLower(m[1]), m[2], f.Rel, i + 1})
				}
			}
		}
	}
	return out
}

func goMod(f File) []Dep {
	var out []Dep
	inBlock := false
	for i, l := range strings.Split(string(f.Data), "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "require ("):
			inBlock = true
			continue
		case inBlock && t == ")":
			inBlock = false
			continue
		}
		if !inBlock && !strings.HasPrefix(t, "require ") {
			continue
		}
		if m := goRequire.FindStringSubmatch(t); m != nil {
			out = append(out, Dep{"Go", m[1], m[2], f.Rel, i + 1})
		}
	}
	return out
}

func lineContaining(data []byte, needle string) int {
	idx := strings.Index(string(data), needle)
	if idx < 0 {
		return 0
	}
	return lineOf(data, idx)
}

func npmLock(f File) []Dep {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(f.Data, &lock) != nil {
		return nil
	}
	var out []Dep
	seen := map[string]bool{}
	for k, p := range lock.Packages {
		i := strings.LastIndex(k, "node_modules/")
		if i < 0 || p.Link || p.Version == "" {
			continue
		}
		name := k[i+len("node_modules/"):]
		if seen[name+"@"+p.Version] {
			continue
		}
		seen[name+"@"+p.Version] = true
		out = append(out, Dep{"npm", name, p.Version, f.Rel, lineContaining(f.Data, `"`+k+`"`)})
	}
	if len(lock.Packages) == 0 {
		for name, d := range lock.Dependencies {
			out = append(out, Dep{"npm", name, d.Version, f.Rel, lineContaining(f.Data, `"`+name+`"`)})
		}
	}
	return out
}

func npmManifest(f File) []Dep {
	var pj struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(f.Data, &pj) != nil {
		return nil
	}
	var out []Dep
	for _, m := range []map[string]string{pj.Dependencies, pj.DevDependencies} {
		for name, v := range m {
			if exactVer.MatchString(v) {
				out = append(out, Dep{"npm", name, v, f.Rel, lineContaining(f.Data, `"`+name+`"`)})
			}
		}
	}
	return out
}
