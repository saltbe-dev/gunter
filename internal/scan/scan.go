package scan

import (
	"context"
	"fmt"
	"os/exec"
	"path"
	"strings"

	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/internal/intel"
)

// Options configures a static scan.
type Options struct {
	// Key is the local key for keyed hashes of secrets.
	Key []byte
	// OSVDirs hold local OSV advisories (JSON files or all.zip archives).
	OSVDirs []string
	// Intel is the Gunter Intel list (packages known to be malicious).
	Intel *intel.Index
	// External runs osv-scanner and gitleaks when they are on PATH.
	External bool
	// LookPath finds external tools (tests replace it).
	LookPath func(string) (string, error)
}

// Result is the outcome of a static scan.
type Result struct {
	Findings []findings.Finding
	Files    int
	Deps     int
	// Notes say what was not checked (no OSV copy, tool failed, ...).
	Notes []string
	// Tools lists the external scanners that ran.
	Tools []string
}

// Run scans the project at root.
func Run(ctx context.Context, root string, opt Options) (*Result, error) {
	files, err := Walk(root)
	if err != nil {
		return nil, err
	}
	res := &Result{Files: len(files)}
	var fs []findings.Finding
	for _, f := range files {
		runRules(f, &fs)
		if lang(f.Rel) == "go" && !strings.HasSuffix(f.Rel, "_test.go") {
			goChecks(f, &fs)
		}
		secretChecks(f, opt.Key, &fs)
	}
	deps := Deps(files)
	res.Deps = len(deps)
	if len(deps) > 0 {
		if len(opt.OSVDirs) == 0 {
			res.Notes = append(res.Notes, "no local OSV database: dependencies were not checked for CVEs (run gunter osv update)")
		} else {
			vulns, err := MatchOSV(opt.OSVDirs, deps)
			if err != nil {
				res.Notes = append(res.Notes, "OSV database: "+err.Error())
			}
			for i, vs := range vulns {
				for _, v := range vs {
					fs = append(fs, depFinding(deps[i], v, findings.SourceDeps, ""))
				}
			}
		}
		for _, d := range deps {
			eco := strings.ToLower(d.Ecosystem)
			for _, e := range opt.Intel.MatchPackage(eco, d.Name, d.Version) {
				fs = append(fs, findings.Finding{
					ID:        findings.Fingerprint("intel-package", d.Ecosystem, d.Name, d.Version, e.ID),
					Checklist: "GA-12", Rule: "intel-package", Title: "Known-malicious package " + d.Name,
					Severity: e.Severity, Source: findings.SourceDeps, File: d.File, Line: d.Line,
					Package: d.Ecosystem + ":" + d.Name, Version: d.Version, Advisory: e.ID,
					What:     fmt.Sprintf("%s %s is listed in Gunter Intel (%s): %s", d.Name, d.Version, e.ID, e.Description),
					Why:      "It is known to be malicious; installing or running it can compromise the machine.",
					Evidence: fmt.Sprintf("%s:%d; evidence: %s", d.File, d.Line, e.Source),
					Fix:      "Remove the package, check the machines where it was installed, and rotate secrets they could read.",
				})
			}
		}
	}
	if opt.External {
		look := opt.LookPath
		if look == nil {
			look = exec.LookPath
		}
		for _, t := range ExternalTools {
			bin, err := look(t.Name)
			if err != nil {
				continue
			}
			tf, err := t.run(ctx, bin, root)
			if err != nil {
				res.Notes = append(res.Notes, err.Error())
				continue
			}
			res.Tools = append(res.Tools, t.Name+" ("+t.License+")")
			fs = append(fs, tf...)
		}
	}
	res.Findings = dedupe(fs)
	findings.Sort(res.Findings)
	return res, nil
}

func dedupe(fs []findings.Finding) []findings.Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		if !seen[f.ID] {
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	return out
}

func depFinding(d Dep, v Vuln, source, tool string) findings.Finding {
	cve := v.ID
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			cve = a + " / " + v.ID
			break
		}
	}
	fix := "Upgrade " + d.Name + " to a version without this advisory and update the lockfile."
	if v.Fixed != "" {
		switch d.Ecosystem {
		case "npm":
			fix = fmt.Sprintf("npm install %s@%s  (in %s), then commit package-lock.json", d.Name, v.Fixed, path.Dir(d.File))
		case "Go":
			fix = fmt.Sprintf("go get %s@v%s && go mod tidy", d.Name, strings.TrimPrefix(v.Fixed, "v"))
		case "PyPI":
			fix = fmt.Sprintf("%s==%s in %s", d.Name, v.Fixed, d.File)
		}
	}
	return findings.Finding{
		ID:        findings.Fingerprint("vulnerable-dependency", d.Ecosystem, d.Name, d.Version, v.ID),
		Checklist: "GA-12", Rule: "vulnerable-dependency", Title: fmt.Sprintf("%s %s has a known vulnerability (%s)", d.Name, d.Version, cve),
		Severity: v.Severity, Source: source, Tool: tool, File: d.File, Line: d.Line,
		Package: d.Ecosystem + ":" + d.Name, Version: d.Version, FixedVersion: v.Fixed, Advisory: v.ID,
		What:     v.Summary,
		Why:      "Known vulnerabilities in dependencies are scanned for and exploited automatically.",
		Evidence: fmt.Sprintf("%s:%d: %s@%s, advisory %s", d.File, d.Line, d.Name, d.Version, v.ID),
		Fix:      fix,
	}
}
