package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// OSV advisories (https://ossf.github.io/osv-schema/), read from a local
// copy: JSON files and the "all.zip" archives the OSV project publishes per
// ecosystem. Scans never go online; "gunter osv update" refreshes the copy.

type osvVuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Withdrawn string `json:"withdrawn"`
}

// Vuln is an advisory that affects a dependency.
type Vuln struct {
	ID       string
	Aliases  []string
	Summary  string
	Severity string
	Fixed    string // first fixed version, if known
}

// OSVEcosystems are the ecosystems "gunter osv update" downloads by default.
var OSVEcosystems = []string{"npm", "Go", "PyPI"}

// OSVBaseURL is where OSV publishes its archives.
const OSVBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"

// UpdateOSV downloads ECOSYSTEM/all.zip into dir.
func UpdateOSV(ctx context.Context, dir, ecosystem string) (int64, error) {
	if strings.ContainsAny(ecosystem, "/\\.") || ecosystem == "" {
		return 0, errors.New("invalid ecosystem")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, OSVBaseURL+"/"+ecosystem+"/all.zip", nil)
	if err != nil {
		return 0, err
	}
	resp, err := (&http.Client{Timeout: 15 * time.Minute}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := fsutil.EnsureDir(dir); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".osv-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, 2<<30))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if _, err := zip.OpenReader(tmp.Name()); err != nil {
		return 0, fmt.Errorf("not a zip archive: %w", err)
	}
	return n, os.Rename(tmp.Name(), filepath.Join(dir, ecosystem+".zip"))
}

// MatchOSV returns advisories affecting deps, from the local copies in dirs.
func MatchOSV(dirs []string, deps []Dep) (map[int][]Vuln, error) {
	byName := map[string][]int{}
	for i, d := range deps {
		k := strings.ToLower(d.Ecosystem + ":" + d.Name)
		byName[k] = append(byName[k], i)
	}
	out := map[int][]Vuln{}
	if len(deps) == 0 {
		return out, nil
	}
	needles := map[string]bool{}
	for _, d := range deps {
		needles[`"`+d.Name+`"`] = true
	}
	consider := func(b []byte) {
		hit := false
		for n := range needles {
			if bytes.Contains(b, []byte(n)) {
				hit = true
				break
			}
		}
		if !hit {
			return
		}
		var v osvVuln
		if json.Unmarshal(b, &v) != nil || v.Withdrawn != "" {
			return
		}
		for _, a := range v.Affected {
			for _, i := range byName[strings.ToLower(a.Package.Ecosystem+":"+a.Package.Name)] {
				if fixed, ok := affects(a.Versions, a.Ranges, deps[i].Version); ok {
					out[i] = append(out[i], Vuln{ID: v.ID, Aliases: v.Aliases, Summary: firstNonEmpty(v.Summary, v.Details), Severity: osvSeverity(v.DatabaseSpecific.Severity), Fixed: fixed})
				}
			}
		}
	}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			switch {
			case strings.HasSuffix(p, ".json"):
				if b, err := fsutil.ReadFileLimit(p, 8<<20); err == nil {
					consider(b)
				}
			case strings.HasSuffix(p, ".zip"):
				zr, err := zip.OpenReader(p)
				if err != nil {
					return nil
				}
				for _, zf := range zr.File {
					if zf.UncompressedSize64 > 8<<20 {
						continue
					}
					rc, err := zf.Open()
					if err != nil {
						continue
					}
					b, _ := io.ReadAll(rc)
					rc.Close()
					consider(b)
				}
				zr.Close()
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, err
		}
	}
	return out, nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x = strings.TrimSpace(x); x != "" {
			if len(x) > 300 {
				x = x[:300] + "…"
			}
			return x
		}
	}
	return ""
}

func osvSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MODERATE", "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	}
	return "medium"
}

type osvRange = struct {
	Type   string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced"`
		Fixed        string `json:"fixed"`
		LastAffected string `json:"last_affected"`
	} `json:"events"`
}

// affects reports whether version is affected, and the first fixed version.
func affects(versions []string, ranges []osvRange, version string) (string, bool) {
	v := strings.TrimPrefix(version, "v")
	fixed := ""
	for _, r := range ranges {
		for _, e := range r.Events {
			if e.Fixed != "" && (fixed == "" || compareVersions(e.Fixed, fixed) < 0) && compareVersions(v, e.Fixed) < 0 {
				fixed = e.Fixed
			}
		}
	}
	for _, x := range versions {
		if strings.TrimPrefix(x, "v") == v {
			return fixed, true
		}
	}
	for _, r := range ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		in := false
		for _, e := range r.Events {
			switch {
			case e.Introduced != "":
				if e.Introduced == "0" || compareVersions(v, e.Introduced) >= 0 {
					in = true
				}
			case e.Fixed != "":
				if in && compareVersions(v, e.Fixed) < 0 {
					return fixed, true
				}
				in = false
			case e.LastAffected != "":
				if in && compareVersions(v, e.LastAffected) <= 0 {
					return fixed, true
				}
				in = false
			}
		}
		if in {
			return fixed, true
		}
	}
	return "", false
}

// compareVersions compares dotted versions with an optional pre-release
// ("1.2.3-rc.1" < "1.2.3"). Good enough for semver, Go and most PyPI pins.
func compareVersions(a, b string) int {
	a, b = strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")
	split := func(s string) (string, string) {
		if i := strings.IndexAny(s, "+"); i >= 0 {
			s = s[:i]
		}
		if i := strings.IndexByte(s, '-'); i >= 0 {
			return s[:i], s[i+1:]
		}
		return s, ""
	}
	am, ap := split(a)
	bm, bp := split(b)
	if c := comparePart(strings.Split(am, "."), strings.Split(bm, ".")); c != 0 {
		return c
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return comparePart(strings.Split(ap, "."), strings.Split(bp, "."))
}

func comparePart(a, b []string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case x == y:
			continue
		case xerr == nil && yerr == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case x == "":
			return -1
		case y == "":
			return 1
		default:
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
