package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/findings"
)

// fakeCloud is a local stand-in for Saltbe's service.
type fakeCloud struct {
	mu       sync.Mutex
	key      string
	uploads  [][]byte
	badAuth  int
	intelHit int
	project  string
	list     string
}

func (f *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.key {
		f.badAuth++
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	past, future := time.Now().Add(-time.Hour).UTC(), time.Now().Add(time.Hour).UTC()
	switch r.URL.Path {
	case "/config":
		json.NewEncoder(w).Encode(map[string]string{"intel_url": "http://" + r.Host + "/intel/list.json"})
	case "/intel/list.json", "/intel/list.json.minisig":
		f.intelHit++
		p := f.list
		if strings.HasSuffix(r.URL.Path, ".minisig") {
			p += ".minisig"
		}
		b, _ := os.ReadFile(p)
		w.Write(b)
	case "/schedules":
		json.NewEncoder(w).Encode([]map[string]any{
			{"id": "s1", "project_id": f.project, "kind": "static", "reason": "push", "due": past},
			{"id": "s2", "project_id": "unknown-00000000", "kind": "static", "reason": "weekly", "due": past},
			{"id": "s3", "project_id": f.project, "kind": "full", "reason": "weekly", "due": future},
		})
	case "/history":
		b, _ := io.ReadAll(r.Body)
		f.uploads = append(f.uploads, b)
	default:
		http.NotFound(w, r)
	}
}

// TestCloudConnector proves that what leaves for the cloud is only findings
// and metrics: the test fails if code, evidence, a path, a secret or a
// token appears in the payload.
func TestCloudConnector(t *testing.T) {
	e := newEnv(t)
	app := copyVulnapp(t)
	e.mustCLI("audit", "run", "--no-external", app)
	real, _ := filepath.EvalSymlinks(app)

	dir := t.TempDir()
	ikey := filepath.Join(dir, "saltbe")
	e.mustCLI("intel", "keygen", "--out", ikey)
	e.mustCLI("intel", "trust", ikey+".pub")
	list, _ := e.publishIntel(dir, ikey, 7, patternEntry)

	// A test key: clearly not a real one.
	key := "EXEMPLO-NAO-E-CHAVE-" + fmt.Sprint(time.Now().UnixNano())
	fc := &fakeCloud{key: key, project: findings.ProjectID(real), list: list}
	srv := httptest.NewServer(fc)
	defer srv.Close()

	s := e.startServeWith(map[string]any{"servers": map[string]any{}, "project_roots": []string{filepath.Dir(real)},
		"cloud": map[string]any{"enabled": true, "url": srv.URL, "every": "1h"}})
	ctx := context.Background()
	if _, err := s.admin.CloudSync(ctx); err == nil {
		t.Fatal("sync without a key")
	}
	if err := s.admin.CloudLogin(ctx, key); err != nil {
		t.Fatal(err)
	}
	raw, err := s.admin.CloudSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		IntelUpdated bool     `json:"intel_updated"`
		Queued       []string `json:"queued_schedules"`
		Uploaded     bool
	}
	json.Unmarshal(raw, &res)
	if !res.IntelUpdated || !res.Uploaded || len(res.Queued) != 1 || res.Queued[0] != "s1" {
		t.Fatalf("sync: %s", raw)
	}
	// real-time Intel: fetched from the cloud with the key, verified, installed
	if h, _ := s.admin.Health(ctx); h.IntelVersion != 7 {
		t.Fatalf("intel version %d", h.IntelVersion)
	}
	// the due schedule went to Brine, to run on the user's machine
	reqs, _ := s.admin.Requests(ctx, 0)
	found := false
	for _, r := range reqs {
		if r.Kind == "scheduled_audit" && strings.Contains(string(r.Payload), `"schedule":"s1"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("scheduled_audit not queued: %+v", reqs)
	}
	// a second sync does not hand the same run again
	s.admin.CloudSync(ctx)
	reqs, _ = s.admin.Requests(ctx, 0)
	n := 0
	for _, r := range reqs {
		if r.Kind == "scheduled_audit" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d scheduled_audit requests", n)
	}

	fc.mu.Lock()
	body := string(fc.uploads[len(fc.uploads)-1])
	bad := fc.badAuth
	fc.mu.Unlock()
	if bad != 0 {
		t.Fatal("request without the key")
	}
	if !strings.Contains(body, "idor-lookup") || !strings.Contains(body, `"mean_time_to_fix_seconds"`) {
		t.Fatalf("payload lacks findings or metrics: %.300s", body)
	}
	assertNoContent(t, e, real, body)

	// the payload Brine can show is the same kind of document
	p, err := s.admin.CloudPayload(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertNoContent(t, e, real, string(p))
}

func assertNoContent(t *testing.T, e *env, app, body string) {
	t.Helper()
	// no code: no line of the project's files
	filepath.Walk(app, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() && (fi.Name() == ".git" || fi.Name() == ".gunter") {
			return filepath.SkipDir
		}
		if fi.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if len(l) >= 16 && strings.Contains(body, l) {
				t.Errorf("code from %s in the payload: %q", p, l)
			}
		}
		return nil
	})
	// no evidence, paths, secrets or tokens
	var rep struct {
		Findings []struct {
			Evidence, What, File string
			Secret               *struct {
				Masked    string `json:"masked"`
				KeyedHash string `json:"keyed_hash"`
			}
		}
	}
	b, _ := os.ReadFile(filepath.Join(app, ".gunter", "report.json"))
	json.Unmarshal(b, &rep)
	secrets := 0
	for _, f := range rep.Findings {
		for _, s := range []string{f.Evidence, f.What} {
			if len(s) >= 16 && strings.Contains(body, s) {
				t.Errorf("finding text in the payload: %q", s)
			}
		}
		if f.Secret != nil {
			secrets++
			if strings.Contains(body, f.Secret.Masked) || strings.Contains(body, f.Secret.KeyedHash) {
				t.Error("secret reference in the payload")
			}
		}
	}
	if secrets == 0 {
		t.Fatal("test project has no secret finding: the check would prove nothing")
	}
	if strings.Contains(body, app) || strings.Contains(body, "vulnapp/") {
		t.Error("project path in the payload")
	}
	for _, f := range []string{"admin-token", "http-token", "cloud/key"} {
		if tok, _ := os.ReadFile(filepath.Join(e.home, f)); len(tok) > 0 && strings.Contains(body, strings.TrimSpace(string(tok))) {
			t.Errorf("%s in the payload", f)
		}
	}
	if _, s := detect.Redact(body); len(s) > 0 {
		t.Errorf("something secret-like in the payload: %v", s[0].Type)
	}
}
