package e2e

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var jobIDRe = regexp.MustCompile(`Fix job ([a-f0-9]{12})`)

const (
	idorQuery  = `"SELECT id, owner, item, total FROM orders WHERE id = ?", id)`
	fixedQuery = `"SELECT id, owner, item, total FROM orders WHERE id = ? AND owner = ?", id, user)`
)

func findingByRule(t *testing.T, app, rule string) string {
	t.Helper()
	for _, f := range readReport(t, app).Findings {
		if f.Rule == rule {
			return f.ID
		}
	}
	t.Fatalf("no %s finding", rule)
	return ""
}

func jobID(t *testing.T, out string) string {
	t.Helper()
	m := jobIDRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no job in: %s", out)
	}
	return m[1]
}

// requests returns the kinds of the requests waiting for Brine.
func (e *env) requests(t *testing.T) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	files, _ := filepath.Glob(filepath.Join(e.home, "requests", "*.json"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		var r struct {
			Kind    string
			Payload map[string]any
		}
		json.Unmarshal(b, &r)
		out[r.Kind] = append(out[r.Kind], r.Payload)
	}
	return out
}

func editFile(t *testing.T, path, old, new string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), old) {
		t.Fatalf("edit %s: %v", path, err)
	}
	os.WriteFile(path, []byte(strings.Replace(string(b), old, new, 1)), 0o644)
}

// TestFixIDOR is the spec's test for Phase 6.5: in the vulnerable app an
// IDOR is found, fixed by a (scripted) session and the re-test passes;
// the diff waits for approval and nothing is merged.
func TestFixIDOR(t *testing.T) {
	e := newEnv(t)
	e.mustCLI("init")
	app := copyVulnapp(t)
	head := strings.TrimSpace(git(t, app, "rev-parse", "HEAD"))
	e.mustCLI("audit", "run", "--no-external", app)
	idor := findingByRule(t, app, "idor-lookup")

	j := jobID(t, e.mustCLI("fix", "start", "--project", app, idor))
	reqs := e.requests(t)
	if len(reqs["fix_session"]) != 1 {
		t.Fatalf("no fix_session request for Brine: %v", reqs)
	}
	s := reqs["fix_session"][0]
	if s["branch"] != "gunter/fix-"+j || !strings.Contains(s["snippet"].(string), "WHERE id = ?") || !strings.Contains(s["prompt"].(string), "Do not push") {
		t.Fatalf("fix_session payload: %v", s)
	}
	wt := filepath.Join(app, ".gunter", "fix", j)

	// attempt 1: the session only adds a comment
	editFile(t, filepath.Join(wt, "main.go"), "func (a *app) order(", "// order returns one order.\nfunc (a *app) order(")
	out := e.mustCLI("fix", "done", j, "--note", "added a comment")
	if !strings.Contains(out, "Re-test failed (attempt 1 of 3)") || !strings.Contains(out, "still there") {
		t.Fatalf("attempt 1: %s", out)
	}
	if p := e.mustCLI("fix", "prompt", j); !strings.Contains(p, "attempt 2 of 3") || !strings.Contains(p, "Last re-test failed") {
		t.Fatalf("retry prompt: %s", p)
	}

	// attempt 2: the real fix, committed by the session
	editFile(t, filepath.Join(wt, "main.go"), idorQuery, fixedQuery)
	git(t, wt, "commit", "-qam", "Scope order lookup to the owner")
	out = e.mustCLI("fix", "done", j, "--note", "scoped the order lookup to the logged-in user")
	if !strings.Contains(out, "Re-test passed (attempt 2)") {
		t.Fatalf("attempt 2: %s", out)
	}
	diff, _ := os.ReadFile(filepath.Join(app, ".gunter", "fix", j+".diff"))
	pr, _ := os.ReadFile(filepath.Join(app, ".gunter", "fix", j+".pr.md"))
	if !strings.Contains(string(diff), "AND owner = ?") || !strings.Contains(string(pr), "Nothing was merged or pushed") {
		t.Fatalf("diff/PR:\n%s\n%s", diff, pr)
	}
	reqs = e.requests(t)
	if len(reqs["fix_ready"]) != 1 || len(reqs["memory"]) != 1 {
		t.Fatalf("requests: %v", reqs)
	}
	if !strings.Contains(reqs["memory"][0]["text"].(string), "IDOR") && !strings.Contains(reqs["memory"][0]["text"].(string), "GA-06") {
		t.Fatalf("lesson: %v", reqs["memory"][0])
	}

	// nothing merged: main is untouched and still vulnerable
	if h := strings.TrimSpace(git(t, app, "rev-parse", "HEAD")); h != head {
		t.Fatal("main branch moved")
	}
	if b, _ := os.ReadFile(filepath.Join(app, "main.go")); !strings.Contains(string(b), idorQuery) {
		t.Fatal("main worktree changed")
	}
	if _, err := e.cli("fix", "done", j); err == nil {
		t.Fatal("done accepted on a ready job")
	}

	// the lesson is in the project memory
	if p := e.mustCLI("audit", "prompt", app); !strings.Contains(p, "Lessons from past fixes") {
		t.Fatal("lesson missing from the audit prompt")
	}

	// approval closes the finding in the metrics
	e.mustCLI("fix", "approve", j)
	var m struct {
		Fixed                int     `json:"fixed"`
		MeanTimeToFixSeconds float64 `json:"mean_time_to_fix_seconds"`
	}
	json.Unmarshal([]byte(e.mustCLI("metrics", "--project", app, "--json")), &m)
	if m.Fixed != 1 || m.MeanTimeToFixSeconds <= 0 {
		t.Fatalf("metrics after approval: %+v", m)
	}
	// and merging the branch (the user's step) keeps it fixed on rescan
	git(t, app, "merge", "-q", "--no-edit", "gunter/fix-"+j)
	e.mustCLI("audit", "run", "--no-external", app)
	for _, f := range readReport(t, app).Findings {
		if f.ID == idor {
			t.Fatal("IDOR still open after merge")
		}
	}
}

// TestFixDynamicIDOR re-tests a finding of the dynamic tests against the
// fixed app built from the worktree.
func TestFixDynamicIDOR(t *testing.T) {
	e := newEnv(t)
	e.mustCLI("init")
	app := copyVulnapp(t)
	target := startVulnapp(t, app)
	p := vulnPlan(target)
	p["categories"] = []string{"idor"}
	b, _ := json.Marshal(p)
	plan := filepath.Join(t.TempDir(), "plan.json")
	os.WriteFile(plan, b, 0o600)
	pw := []string{"VULN_PW_ALICE=alice123", "VULN_PW_BOB=hunter2"}
	run := func(args ...string) string {
		cmd := exec.Command(gunterBin, args...)
		cmd.Env = append(e.environ(), pw...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("gunter %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("dynamic", "run", "--project", app, plan)
	idor := findingByRule(t, app, "dyn-idor")
	if _, err := e.cli("fix", "start", "--project", app, idor); err == nil {
		t.Fatal("dynamic finding started without a plan")
	}
	j := jobID(t, run("fix", "start", "--project", app, "--plan", plan, idor))
	wt := filepath.Join(app, ".gunter", "fix", j)
	editFile(t, filepath.Join(wt, "main.go"), idorQuery, fixedQuery)
	fixed := startVulnapp(t, wt)
	out := run("fix", "done", j, "--target", fixed+"/", "--note", "owner check")
	if !strings.Contains(out, "Re-test passed") {
		t.Fatalf("dynamic re-test: %s", out)
	}
	if strings.Contains(out, "alice123") {
		t.Fatal("password printed")
	}
}

func TestFixAttemptsAndAutoMode(t *testing.T) {
	e := newEnv(t)
	e.mustCLI("init")
	app := copyVulnapp(t)
	e.mustCLI("audit", "run", "--no-external", app)
	sqli := findingByRule(t, app, "sql-concatenation")
	j := jobID(t, e.mustCLI("fix", "start", "--project", app, sqli))
	if _, err := e.cli("fix", "start", "--project", app, sqli); err == nil {
		t.Fatal("second job for the same finding")
	}
	var out string
	for i := 0; i < 3; i++ {
		out = e.mustCLI("fix", "done", j)
	}
	if !strings.Contains(out, "No attempts left") || len(e.requests(t)["fix_help"]) != 1 {
		t.Fatalf("after 3 attempts: %s", out)
	}
	e.mustCLI("fix", "cancel", j)
	if strings.Contains(git(t, app, "branch"), "gunter/fix-"+j) {
		t.Fatal("branch not removed")
	}

	// "find" mode (default) opens nothing; "fix" mode opens jobs
	if out := e.mustCLI("audit", "run", "--no-external", app); jobIDRe.MatchString(out) {
		t.Fatalf("find mode opened jobs: %s", out)
	}
	e.mustCLI("fix", "mode", "--project", app, "fix")
	out = e.mustCLI("audit", "run", "--no-external", app)
	if n := len(jobIDRe.FindAllString(out, -1)); n == 0 || n > 3 {
		t.Fatalf("fix mode opened %d jobs: %s", n, out)
	}
}

// TestServeFixAPI drives the flow the way Brine does: admin API only.
func TestServeFixAPI(t *testing.T) {
	e := newEnv(t)
	app := copyVulnapp(t)
	s := e.startServeWith(map[string]any{"servers": map[string]any{}, "project_roots": []string{filepath.Dir(app)}})
	ctx := context.Background()
	if _, err := s.admin.FixStart(ctx, t.TempDir(), "x", nil); err == nil {
		t.Fatal("fix outside project_roots accepted")
	}
	if err := s.admin.FixMode(ctx, app, "fix"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.admin.Audit(ctx, app); err != nil {
		t.Fatal(err)
	}
	var jobs []struct {
		ID, Status, Worktree string
		Finding              struct{ Rule string }
	}
	raw, err := s.admin.FixJobs(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(raw, &jobs)
	if len(jobs) == 0 {
		t.Fatalf("fix mode opened no jobs: %s", raw)
	}
	reqs, _ := s.admin.Requests(ctx, 0)
	sessions := 0
	for _, r := range reqs {
		if r.Kind == "fix_session" {
			sessions++
		}
	}
	if sessions != len(jobs) {
		t.Fatalf("%d jobs, %d fix_session requests", len(jobs), sessions)
	}
	j := jobs[0]
	if _, err := s.admin.FixApprove(ctx, j.ID, "u"); err == nil {
		t.Fatal("approved before the re-test")
	}
	if err := s.admin.FixCancel(ctx, j.ID, "u"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(j.Worktree); err == nil {
		t.Fatal("worktree kept after cancel")
	}
}
