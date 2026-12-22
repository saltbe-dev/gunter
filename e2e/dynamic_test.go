package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// startVulnapp builds the app in dir and runs it on localhost.
func startVulnapp(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "vulnapp")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build vulnapp: %v %s", err, out)
	}
	run := exec.Command(bin, "--listen", "127.0.0.1:0")
	buf := &syncBuf{}
	run.Stderr = buf
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { run.Process.Kill(); run.Wait() })
	var url string
	re := regexp.MustCompile(`listening on (http://\S+)`)
	waitFor(t, "vulnapp", 10*time.Second, func() bool {
		m := re.FindStringSubmatch(buf.String())
		if m != nil {
			url = m[1]
		}
		return m != nil
	})
	return url
}

func vulnPlan(target string) map[string]any {
	return map[string]any{
		"format": "gunter-dynamic/1", "target": target + "/", "rate": 20,
		"auth": map[string]any{
			"login": map[string]any{"method": "POST", "path": "/login", "form": map[string]string{"user": "{username}", "password": "{password}"}},
			"users": []map[string]string{{"name": "alice", "username": "alice", "password_env": "VULN_PW_ALICE"}, {"name": "bob", "username": "bob", "password_env": "VULN_PW_BOB"}},
		},
		"endpoints":   []map[string]any{{"method": "GET", "path": "/api/products", "params": map[string]string{"name": "apple"}}},
		"objects":     []map[string]string{{"path": "/api/orders/2", "owner": "bob"}, {"path": "/api/orders/1", "owner": "alice"}},
		"writes":      []map[string]any{{"method": "POST", "path": "/api/profile", "form": map[string]string{"email": "gunter-test@example.invalid"}}},
		"ssrf":        []map[string]string{{"method": "GET", "path": "/api/fetch", "param": "url"}},
		"brute_force": map[string]any{"user": "alice", "attempts": 6},
	}
}

func TestDynamicVulnapp(t *testing.T) {
	e := newEnv(t)
	app := copyVulnapp(t)
	target := startVulnapp(t, app)
	b, _ := json.Marshal(vulnPlan(target))
	plan := filepath.Join(t.TempDir(), "plan.json")
	os.WriteFile(plan, b, 0o600)

	// approve the write tests from "the UI" (here: the CLI) as they come
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			out, _ := e.cli("approvals")
			for _, m := range approvalIDRe.FindAllStringSubmatch(out, -1) {
				e.cli("approve", m[1])
			}
		}
	}()
	cmd := exec.Command(gunterBin, "dynamic", "run", "--project", app, "--approval-timeout", "20s", plan)
	cmd.Env = append(e.environ(), "VULN_PW_ALICE=alice123", "VULN_PW_BOB=hunter2")
	outb, err := cmd.CombinedOutput()
	out := string(outb)
	if err != nil {
		t.Fatalf("dynamic run: %v\n%s", err, out)
	}
	if strings.Contains(out, "alice123") || strings.Contains(out, "hunter2") {
		t.Fatal("test account password printed")
	}
	for _, rule := range []string{"SQL injection", "Other users' data readable", "Cookie session", "CORS trusts any origin", "State change accepted", "Server fetches URLs", "brute-force", "Security headers"} {
		if !strings.Contains(out, rule) {
			t.Errorf("dynamic tests missed %q\n%s", rule, out)
		}
	}
	if !strings.Contains(out, "localhost") && !strings.Contains(out, "loopback") {
		t.Errorf("authorization not shown: %s", out)
	}
	// findings are recorded in the project
	r := readReport(t, app)
	dyn := 0
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Rule, "dyn-") {
			dyn++
		}
	}
	if dyn < 7 {
		t.Fatalf("only %d dynamic findings recorded", dyn)
	}
	for _, s := range []string{"alice123", "hunter2"} {
		if b, _ := os.ReadFile(filepath.Join(app, ".gunter", "report.json")); strings.Contains(string(b), s) {
			t.Fatal("password stored in the report")
		}
	}
}

func TestDynamicRefusesNonTargets(t *testing.T) {
	e := newEnv(t)
	for _, u := range []string{"ftp://127.0.0.1/", "http://user:pw@127.0.0.1/"} {
		b, _ := json.Marshal(map[string]any{"format": "gunter-dynamic/1", "target": u})
		plan := filepath.Join(t.TempDir(), "plan.json")
		os.WriteFile(plan, b, 0o600)
		if out, err := e.cli("dynamic", "run", plan); err == nil {
			t.Errorf("%s accepted: %s", u, out)
		}
	}
	out := e.mustCLI("target", "verify", "example.test")
	if !strings.Contains(out, "_gunter-verify.example.test") || !strings.Contains(out, "/.well-known/gunter-verify.txt") {
		t.Fatalf("verify instructions: %s", out)
	}
}
