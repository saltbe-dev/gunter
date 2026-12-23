package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saltbe-dev/gunter/internal/findings"
)

func scanVulnapp(t *testing.T) *Result {
	t.Helper()
	res, err := Run(context.Background(), "../../testdata/vulnapp", Options{Key: []byte("k"), OSVDirs: []string{"../../testdata/osv"}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestVulnappStatic(t *testing.T) {
	res := scanVulnapp(t)
	want := map[string]string{ // rule -> checklist item it must map to
		"sql-concatenation":     "GA-04",
		"idor-lookup":           "GA-06",
		"cookie-flags":          "GA-17",
		"cors-reflected-origin": "GA-18",
		"vulnerable-dependency": "GA-12",
		"ssrf-user-url":         "GA-16",
	}
	got := map[string]findings.Finding{}
	for _, f := range res.Findings {
		got[f.Rule] = f
		if f.Fix == "" || f.Why == "" || f.What == "" || f.Evidence == "" {
			t.Errorf("%s: incomplete finding %+v", f.Rule, f)
		}
	}
	for rule, item := range want {
		f, ok := got[rule]
		if !ok {
			t.Errorf("missing %s; got %v", rule, keys(got))
			continue
		}
		if f.Checklist != item {
			t.Errorf("%s mapped to %s", rule, f.Checklist)
		}
	}
	if d := got["vulnerable-dependency"]; d.FixedVersion != "4.17.19" || !strings.Contains(d.Fix, "lodash@4.17.19") || !strings.Contains(d.Title, "CVE-2020-8203") {
		t.Errorf("dependency finding: %+v", d)
	}
	if c := got["cookie-flags"]; c.Severity != "high" || !strings.Contains(c.Fix, "HttpOnly: true") {
		t.Errorf("cookie finding: %+v", c)
	}
}

func TestFixedCodeIsClean(t *testing.T) {
	dir := t.TempDir()
	src := `package main

import "net/http"

func (a *app) order(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	id := r.PathValue("id")
	rows, _ := a.db.Query("SELECT id, owner FROM orders WHERE id = ? AND owner = ?", id, user)
	_ = rows
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	rows, _ = a.db.Query("SELECT id FROM products WHERE name = ?", r.URL.Query().Get("name"))
}
`
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600)
	res, err := Run(context.Background(), dir, Options{Key: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		t.Errorf("unexpected finding on fixed code: %s %s", f.Rule, f.Evidence)
	}
}

func TestSecretsAreNeverStored(t *testing.T) {
	dir := t.TempDir()
	secret := "ghp_" + strings.Repeat("A1b2", 9)
	os.WriteFile(filepath.Join(dir, "config.js"), []byte("const token = '"+secret+"';\nconst pw = process.env.PASSWORD;\n"), 0o600)
	res, err := Run(context.Background(), dir, Options{Key: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range res.Findings {
		if f.Rule == "hardcoded-secret" {
			n++
			if f.Secret == nil || f.Secret.KeyedHash == "" || !strings.Contains(f.Evidence, "****") {
				t.Errorf("secret finding not masked: %+v", f)
			}
		}
		for _, s := range []string{f.Evidence, f.What, f.Fix, f.Title, f.ID} {
			if strings.Contains(s, secret) || strings.Contains(s, secret[4:20]) {
				t.Fatalf("secret value stored in a finding: %+v", f)
			}
		}
	}
	if n != 1 {
		t.Fatalf("want 1 secret finding, got %d: %+v", n, res.Findings)
	}
}

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"4.17.15", "4.17.19", -1}, {"1.10.0", "1.9.9", 1}, {"1.0.0-rc.1", "1.0.0", -1}, {"v0.3.0", "0.3.0", 0}, {"2.0", "2.0.0", -1}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %d", c.a, c.b, got)
		}
	}
}

func TestExternalAdapters(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "gitleaks"), []byte("#!/bin/sh\necho '[{\"RuleID\":\"github-pat\",\"File\":\"'\"$7\"'/a.env\",\"StartLine\":3,\"Secret\":\"REDACTED\",\"Fingerprint\":\"x\"},{\"RuleID\":\"generic-api-key\",\"File\":\"'\"$7\"'/.gunter/report.json\",\"StartLine\":9}]'\nexit 1\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "osv-scanner"), []byte("#!/bin/sh\necho '{\"results\":[{\"source\":{\"path\":\"/p/package-lock.json\"},\"packages\":[{\"package\":{\"name\":\"minimist\",\"version\":\"1.2.0\",\"ecosystem\":\"npm\"},\"vulnerabilities\":[{\"id\":\"GHSA-xvch-5gv4-984h\",\"summary\":\"Prototype Pollution\",\"aliases\":[\"CVE-2021-44906\"]}],\"groups\":[{\"ids\":[\"GHSA-xvch-5gv4-984h\"],\"max_severity\":\"9.8\"}]}]}]}'\nexit 1\n"), 0o755)
	look := func(n string) (string, error) { return filepath.Join(bin, n), nil }
	res, err := Run(context.Background(), dir, Options{Key: []byte("k"), External: true, LookPath: look})
	if err != nil {
		t.Fatal(err)
	}
	var gl, osv bool
	for _, f := range res.Findings {
		if strings.HasPrefix(f.File, ".gunter/") {
			t.Errorf("Gunter's own file reported: %s", f.File)
		}
		if f.Tool == "gitleaks" && f.Line == 3 {
			gl = true
		}
		if f.Tool == "osv-scanner" && f.Severity == "critical" && strings.Contains(f.Title, "CVE-2021-44906") {
			osv = true
		}
	}
	if !gl || !osv || len(res.Tools) != 2 {
		t.Fatalf("adapters: %+v %v", res.Findings, res.Tools)
	}
}

func keys(m map[string]findings.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRuleSamples(t *testing.T) {
	cases := []struct {
		file, line, rule string
		hit              bool
	}{
		{"a.go", `q := "SELECT * FROM t WHERE a = '" + v + "'"`, "sql-concatenation", true},
		{"a.go", `db.Query(fmt.Sprintf("SELECT * FROM t WHERE a = %s", v))`, "sql-concatenation", true},
		{"a.go", `db.Query("SELECT * FROM t WHERE a = ?", v)`, "sql-concatenation", false},
		{"a.js", "db.query(`SELECT * FROM t WHERE a = ${v}`)", "sql-concatenation", true},
		{"a.js", "db.query('SELECT * FROM t WHERE a = $1', [v])", "sql-concatenation", false},
		{"a.py", `cur.execute(f"SELECT * FROM t WHERE a = {v}")`, "sql-concatenation", true},
		{"a.py", `cur.execute("SELECT * FROM t WHERE a = '%s'" % v)`, "sql-concatenation", true},
		{"a.py", `cur.execute("SELECT * FROM t WHERE a = %s", (v,))`, "sql-concatenation", false},
		{"a.js", `app.use(cors({ origin: '*' }))`, "cors-wildcard", true},
		{"a.go", `w.Header().Set("Access-Control-Allow-Origin", "*")`, "cors-wildcard", true},
		{"a.js", `app.use(cors({ origin: true, credentials: true }))`, "cors-reflected-origin", true},
		{"a.js", "res.cookie('sid', id, { maxAge: 1000 })", "cookie-flags-js", true},
		{"a.js", "res.cookie('sid', id, { httpOnly: true, secure: true })", "cookie-flags-js", false},
		{"a.py", `app.run(debug=True)`, "debug-mode", true},
		{"a.go", `tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}`, "tls-verify-disabled", true},
		{"a.py", `requests.get(request.args["url"])`, "ssrf-user-url", true},
		{"a.go", `// q := "SELECT * FROM t WHERE a = '" + v + "'"`, "sql-concatenation", false},
	}
	for _, c := range cases {
		var fs []findings.Finding
		runRules(File{Rel: c.file, Data: []byte(c.line + "\n")}, &fs)
		hit := false
		for _, f := range fs {
			if f.Rule == c.rule {
				hit = true
			}
		}
		if hit != c.hit {
			t.Errorf("%s %q: %s hit=%v", c.file, c.line, c.rule, hit)
		}
	}
}
