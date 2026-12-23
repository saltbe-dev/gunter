package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/findings"
)

// External scanners Gunter runs when they are installed. Only tools with
// licences compatible with AGPL are integrated, and they are run, not
// embedded:
//
//	osv-scanner  Apache-2.0  https://github.com/google/osv-scanner
//	gitleaks     MIT         https://github.com/gitleaks/gitleaks

// ExternalTool describes one adapter.
type ExternalTool struct {
	Name    string
	License string
	run     func(ctx context.Context, bin, root string) ([]findings.Finding, error)
}

// ExternalTools lists the adapters.
var ExternalTools = []ExternalTool{
	{Name: "osv-scanner", License: "Apache-2.0", run: runOSVScanner},
	{Name: "gitleaks", License: "MIT", run: runGitleaks},
}

func runTool(ctx context.Context, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		err = nil // both tools exit 1 when they find something
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %v", filepath.Base(bin), err)
	}
	return out.Bytes(), nil
}

// ownFile reports whether rel is Gunter's own (its reports, its fix
// worktrees): the external tools walk the whole folder, .gunter included.
func ownFile(rel string) bool { return rel == ".gunter" || strings.HasPrefix(rel, ".gunter/") }

func runGitleaks(ctx context.Context, bin, root string) ([]findings.Finding, error) {
	out, err := runTool(ctx, bin, "dir", "--redact", "--no-banner", "--exit-code", "1", "--report-format", "json", "--report-path", "-", root)
	if err != nil {
		return nil, err
	}
	var leaks []struct {
		RuleID      string `json:"RuleID"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		Fingerprint string `json:"Fingerprint"`
	}
	i := bytes.IndexByte(out, '[')
	if i < 0 {
		return nil, nil
	}
	if err := json.Unmarshal(out[i:], &leaks); err != nil {
		return nil, fmt.Errorf("gitleaks output: %w", err)
	}
	var fs []findings.Finding
	for _, l := range leaks {
		rel, err := filepath.Rel(root, l.File)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = l.File
		}
		rel = filepath.ToSlash(rel)
		if ownFile(rel) {
			continue
		}
		fs = append(fs, findings.Finding{
			ID:        findings.Fingerprint("gitleaks", l.RuleID, rel, strconv.Itoa(l.StartLine)),
			Checklist: "GA-15", Rule: "gitleaks:" + l.RuleID, Title: "Secret in the source code (" + l.RuleID + ")",
			Severity: "high", Source: findings.SourceTool, Tool: "gitleaks", File: rel, Line: l.StartLine,
			What:     "gitleaks found a " + l.RuleID + " secret.",
			Why:      "Anyone with access to the code or its history can use it.",
			Evidence: fmt.Sprintf("%s:%d (value not stored)", rel, l.StartLine),
			Fix:      "Remove it from the code, rotate it, and read it from the environment or a secret manager.",
		})
	}
	return fs, nil
}

func runOSVScanner(ctx context.Context, bin, root string) ([]findings.Finding, error) {
	out, err := runTool(ctx, bin, "scan", "source", "-r", "--format", "json", root)
	if err != nil {
		return nil, err
	}
	var rep struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID      string   `json:"id"`
					Summary string   `json:"summary"`
					Aliases []string `json:"aliases"`
				} `json:"vulnerabilities"`
				Groups []struct {
					IDs         []string `json:"ids"`
					MaxSeverity string   `json:"max_severity"`
				} `json:"groups"`
			} `json:"packages"`
		} `json:"results"`
	}
	i := bytes.IndexByte(out, '{')
	if i < 0 {
		return nil, nil
	}
	if err := json.Unmarshal(out[i:], &rep); err != nil {
		return nil, fmt.Errorf("osv-scanner output: %w", err)
	}
	var fs []findings.Finding
	for _, r := range rep.Results {
		rel, err := filepath.Rel(root, r.Source.Path)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = r.Source.Path
		}
		rel = filepath.ToSlash(rel)
		if ownFile(rel) {
			continue
		}
		for _, p := range r.Packages {
			sev := map[string]string{}
			for _, g := range p.Groups {
				for _, id := range g.IDs {
					sev[id] = cvssToSeverity(g.MaxSeverity)
				}
			}
			for _, v := range p.Vulnerabilities {
				s := sev[v.ID]
				if s == "" {
					s = "medium"
				}
				fs = append(fs, depFinding(Dep{Ecosystem: p.Package.Ecosystem, Name: p.Package.Name, Version: p.Package.Version, File: rel},
					Vuln{ID: v.ID, Aliases: v.Aliases, Summary: v.Summary, Severity: s}, findings.SourceTool, "osv-scanner"))
			}
		}
	}
	return fs, nil
}

func cvssToSeverity(score string) string {
	f, err := strconv.ParseFloat(score, 64)
	switch {
	case err != nil:
		return ""
	case f >= 9:
		return "critical"
	case f >= 7:
		return "high"
	case f >= 4:
		return "medium"
	}
	return "low"
}
