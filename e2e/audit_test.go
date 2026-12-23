package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// copyVulnapp copies testdata/vulnapp into a fresh git repository.
func copyVulnapp(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "vulnapp")
	if out, err := exec.Command("cp", "-r", "../testdata/vulnapp", dst).CombinedOutput(); err != nil {
		t.Fatalf("copy: %v %s", err, out)
	}
	git(t, dst, "init", "-q", "-b", "main")
	git(t, dst, "add", ".")
	git(t, dst, "commit", "-q", "-m", "vulnapp")
	return dst
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return string(out)
}

type reportJSON struct {
	Grade    string `json:"grade"`
	Findings []struct {
		ID, Rule, Checklist, Severity, What, Why, Evidence, Fix string
	} `json:"findings"`
	FixedNow []struct{ ID, Rule string } `json:"fixed_now"`
}

func readReport(t *testing.T, dir string) reportJSON {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ".gunter", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r reportJSON
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAuditVulnapp(t *testing.T) {
	e := newEnv(t)
	app := copyVulnapp(t)
	osv, _ := filepath.Abs("../testdata/osv")
	out := e.mustCLI("audit", "run", "--no-external", "--osv", osv, app)
	if !strings.Contains(out, "Grade F") {
		t.Fatalf("audit: %s", out)
	}
	r := readReport(t, app)
	byRule := map[string]string{}
	for _, f := range r.Findings {
		byRule[f.Rule] = f.ID
		if f.Fix == "" || f.Why == "" || f.Evidence == "" {
			t.Errorf("finding without fix/why/evidence: %+v", f)
		}
	}
	for _, rule := range []string{"sql-concatenation", "idor-lookup", "cookie-flags", "cors-reflected-origin", "vulnerable-dependency"} {
		if byRule[rule] == "" {
			t.Errorf("audit missed %s", rule)
		}
	}
	md, _ := os.ReadFile(filepath.Join(app, ".gunter", "report.md"))
	if !strings.Contains(string(md), "How to fix") || !strings.Contains(string(md), "Checklist coverage") {
		t.Fatal("markdown report incomplete")
	}
	// the planted passwords are reported masked, never stored
	for _, p := range []string{filepath.Join(app, ".gunter", "report.json"), filepath.Join(app, ".gunter", "report.md")} {
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), "alice123") {
			t.Fatalf("secret value in %s", p)
		}
	}
	filepath.Walk(e.home, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "alice123") {
				t.Fatalf("secret value stored in %s", p)
			}
		}
		return nil
	})
	if ig, _ := os.ReadFile(filepath.Join(app, ".gunter", ".gitignore")); string(ig) != "*\n" {
		t.Fatal(".gunter is not ignored by git")
	}

	// the prompt for the CLI session carries the checklist and the leads
	prompt := e.mustCLI("audit", "prompt", app)
	if !strings.Contains(prompt, "GA-18 CORS") || !strings.Contains(prompt, byRule["idor-lookup"]) {
		t.Fatal("prompt lacks checklist or findings")
	}

	// the session's review: a CSRF finding, a dismissed scanner lead
	review := map[string]any{
		"format": "gunter-review/1", "reviewer": "e2e",
		"findings": []map[string]any{{
			"checklist": "GA-10", "title": "Profile update has no CSRF protection", "severity": "medium",
			"file": "main.go", "line": 88, "what": "POST /api/profile changes data with the cookie only.",
			"why": "Another site can change the user's email.", "evidence": "main.go:88 has no token check; key ghp_" + strings.Repeat("Q", 36),
			"fix": "Require a CSRF token and set SameSite=Lax on the session cookie.",
		}},
		"dismissed":   []map[string]any{{"id": byRule["no-http-timeout"], "reason": "test app"}},
		"not_checked": []string{"GA-08"},
	}
	b, _ := json.Marshal(review)
	rp := filepath.Join(app, ".gunter", "review.json")
	os.WriteFile(rp, b, 0o600)
	e.mustCLI("audit", "import", "--project", app, rp)
	r = readReport(t, app)
	var csrf bool
	for _, f := range r.Findings {
		if f.Checklist == "GA-10" {
			csrf = true
			if strings.Contains(f.Evidence, strings.Repeat("Q", 36)) {
				t.Fatal("secret from the review stored")
			}
		}
		if f.ID == byRule["no-http-timeout"] {
			t.Fatal("dismissed finding still open")
		}
	}
	if !csrf {
		t.Fatal("review finding not imported")
	}
	list := e.mustCLI("findings", app)
	if !strings.Contains(list, "false_positive") {
		t.Fatalf("findings list: %s", list)
	}

	// fix CORS in the code, scan again: the finding closes
	main := filepath.Join(app, "main.go")
	src, _ := os.ReadFile(main)
	fixed := strings.Replace(string(src), `w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))`, `if o == "https://app.example.test" { w.Header().Set("Access-Control-Allow-Origin", o) }`, 1)
	os.WriteFile(main, []byte(fixed), 0o600)
	git(t, app, "commit", "-qam", "fix cors")
	e.mustCLI("audit", "run", "--no-external", "--osv", osv, app)
	r = readReport(t, app)
	closed := false
	for _, f := range r.FixedNow {
		if f.Rule == "cors-reflected-origin" {
			closed = true
		}
	}
	if !closed {
		t.Fatalf("fixed finding not closed: %+v", r.FixedNow)
	}
	// the panel shows the time to fix
	m := e.mustCLI("metrics", "--project", app)
	if !strings.Contains(m, "Mean time to fix: ") || strings.Contains(m, "Mean time to fix: –") || !strings.Contains(m, "lodash") {
		t.Fatalf("metrics: %s", m)
	}
	// the review finding stays open: a static scan does not close it
	for _, f := range r.FixedNow {
		if f.Rule == "review" {
			t.Fatal("static scan closed a review finding")
		}
	}
}

// A project audited through a symlink is the same project, not a second one.
func TestAuditSymlinkedProject(t *testing.T) {
	e := newEnv(t)
	app := copyVulnapp(t)
	link := filepath.Join(t.TempDir(), "vulnapp")
	if err := os.Symlink(app, link); err != nil {
		t.Fatal(err)
	}
	e.mustCLI("audit", "run", "--no-external", app)
	e.mustCLI("audit", "run", "--no-external", link)
	files, err := filepath.Glob(filepath.Join(e.home, "projects", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("want one project, got %v (%v)", files, err)
	}
}
