package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/saltbe-dev/gunter/bridge"
	"github.com/saltbe-dev/gunter/internal/brinereq"
)

var servingRe = regexp.MustCompile(`serving on (http://\S+)`)

type served struct {
	base     string
	mcpToken string
	admin    *bridge.Client
	stderr   *syncBuf
	cmd      *exec.Cmd
}

// startServe runs "gunter serve" with the given bridge.json servers.
func (e *env) startServe(servers map[string]any, extraEnv ...string) *served {
	return e.startServeWith(map[string]any{"servers": servers}, extraEnv...)
}

func (e *env) startServeWith(conf map[string]any, extraEnv ...string) *served {
	e.t.Helper()
	os.MkdirAll(e.home, 0o700)
	conf["listen"] = "127.0.0.1:0"
	if _, ok := conf["intel_url"]; !ok {
		conf["intel_url"] = "off"
	}
	cfg, _ := json.Marshal(conf)
	if err := os.WriteFile(filepath.Join(e.home, "bridge.json"), cfg, 0o600); err != nil {
		e.t.Fatal(err)
	}
	cmd := exec.Command(gunterBin, "serve")
	cmd.Env = append(e.environ(), extraEnv...)
	s := &served{stderr: &syncBuf{}, cmd: cmd}
	cmd.Stderr = s.stderr
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { cmd.Process.Signal(os.Interrupt); cmd.Wait(); checkRace(e.t, s.stderr.String()) })
	waitFor(e.t, "gunter serve", 10*time.Second, func() bool {
		m := servingRe.FindStringSubmatch(s.stderr.String())
		if m != nil {
			s.base = m[1]
		}
		return m != nil
	})
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(e.home, n))
		if err != nil {
			e.t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	s.mcpToken = read("http-token")
	s.admin = &bridge.Client{BaseURL: s.base, AdminToken: read("admin-token")}
	return s
}

func (s *served) mcp(t *testing.T, e *env, server string) *httpGunter {
	return &httpGunter{t: t, e: e, url: s.base + "/mcp/" + server, token: s.mcpToken, stderr: s.stderr}
}

type autoGate struct {
	approve bool
	asked   chan bridge.Question
}

func (g *autoGate) Ask(ctx context.Context, q bridge.Question) (bool, string, error) {
	g.asked <- q
	return g.approve, "tester", nil
}

func TestServeBridge(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(`{"version":1,"approval_timeout":"5s","tools":{"read_file":"allow"}}`)
	up, _ := startTestServer(t, "benign", false)
	s := e.startServe(map[string]any{
		"local":  map[string]any{"command": []string{serverBin, "--scenario", "benign"}},
		"remote": map[string]any{"upstream": up},
	})
	ctx := context.Background()

	// the two tokens are not interchangeable
	if _, err := (&bridge.Client{BaseURL: s.base, AdminToken: s.mcpToken}).Health(ctx); err == nil {
		t.Fatal("MCP token opened the admin API")
	}
	bad := s.mcp(t, e, "local")
	bad.token = s.admin.AdminToken
	if m, resp := bad.post("initialize", map[string]any{}, nil); m != nil || resp.StatusCode != 401 {
		t.Fatal("admin token opened an MCP endpoint")
	}
	h, err := s.admin.Health(ctx)
	if err != nil || !h.OK || h.Killed {
		t.Fatalf("health: %+v %v", h, err)
	}

	for _, name := range []string{"local", "remote"} {
		g := s.mcp(t, e, name)
		g.init()
		if g.session == "" {
			t.Fatalf("%s: no session id", name)
		}
		tools := listTools(t, func(m string, p any) *rpcMsg { return g.req(m, p) })
		if !contains(tools, "echo") {
			t.Fatalf("%s: tools %v\n%s", name, tools, s.stderr.String())
		}
		r := decode(t, g.req("tools/call", map[string]any{"name": "read_file", "arguments": map[string]any{"path": "README"}}))
		if r.IsError {
			t.Fatalf("%s: allowed call failed: %+v", name, r)
		}
	}

	// approvals go to Brine's gate
	gate := &autoGate{approve: true, asked: make(chan bridge.Question, 4)}
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go bridge.ForwardApprovals(fctx, s.admin, gate, "pt-BR")
	g := s.mcp(t, e, "local")
	g.init()
	r := decode(t, g.req("tools/call", map[string]any{"name": "echo", "arguments": map[string]any{"text": "oi"}}))
	if r.IsError || r.text() != "oi" {
		t.Fatalf("approved through the gate: %+v", r)
	}
	q := <-gate.asked
	if !strings.Contains(q.Body, "ferramenta echo") || q.Title != bridge.Texts("pt-BR")["approval.call.title"] {
		t.Fatalf("question not localised: %+v", q)
	}
	if !strings.Contains(e.auditLog(), `"decision":"approved"`) {
		t.Fatal("approval not logged")
	}

	// status, tools and log for the Gunter tab
	st, err := s.admin.Status(ctx)
	if err != nil || len(st.Servers) != 2 || st.Servers[0].Endpoint != "/mcp/local" || st.Servers[0].Transport != "stdio" {
		t.Fatalf("status: %+v %v", st, err)
	}
	tl, err := s.admin.Tools(ctx, "remote")
	if err != nil || len(tl) == 0 || tl[0].Hash == "" {
		t.Fatalf("tools: %+v %v", tl, err)
	}
	if lg, err := s.admin.Log(ctx, 10); err != nil || len(lg) == 0 {
		t.Fatalf("log: %v %v", lg, err)
	}

	// kill switch from Brine
	if err := s.admin.Kill(ctx, bridge.KillRequest{Server: "remote", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	gr := s.mcp(t, e, "remote")
	gr.init()
	r = decode(t, gr.req("tools/call", map[string]any{"name": "read_file", "arguments": map[string]any{"path": "x"}}))
	if !r.IsError || !strings.Contains(r.text(), "kill switch") {
		t.Fatalf("kill: %+v", r)
	}
	s.admin.Unkill(ctx, bridge.KillRequest{Server: "remote"})

	// the request channel: Gunter asks, Brine answers
	q2 := &brinereq.Queue{Dir: filepath.Join(e.home, "requests")}
	done := make(chan bridge.RequestResult, 1)
	go func() {
		res, _ := q2.Ask(ctx, bridge.RequestFixSession, map[string]string{"x": "y"})
		done <- res
	}()
	var reqs []bridge.Request
	waitFor(t, "request", 5*time.Second, func() bool { reqs, _ = s.admin.Requests(ctx, time.Second); return len(reqs) == 1 })
	if err := s.admin.Answer(ctx, reqs[0].ID, bridge.RequestResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	if res := <-done; !res.OK {
		t.Fatal("answer lost")
	}

	// routing: off = unchanged; on and Gunter up = Gunter's endpoint
	orig := bridge.MCPServer{Name: "remote", URL: up}
	if got, _ := bridge.Route(ctx, bridge.Off, s.admin, s.base, s.mcpToken, orig); got.URL != up {
		t.Fatal("off must not change the server")
	}
	got, err := bridge.Route(ctx, bridge.On, s.admin, s.base, s.mcpToken, orig)
	if err != nil || got.URL != s.base+"/mcp/remote" {
		t.Fatalf("route on: %+v %v", got, err)
	}
	// on and Gunter down = denied
	s.cmd.Process.Signal(os.Interrupt)
	s.cmd.Wait()
	if _, err := bridge.Route(ctx, bridge.On, s.admin, s.base, s.mcpToken, orig); !errors.Is(err, bridge.ErrDenied) {
		t.Fatalf("Gunter down must deny, got %v", err)
	}
}

func TestServeConfigChecks(t *testing.T) {
	e := newEnv(t)
	os.MkdirAll(e.home, 0o700)
	write := func(s string, mode os.FileMode) {
		os.WriteFile(filepath.Join(e.home, "bridge.json"), []byte(s), mode)
		os.Chmod(filepath.Join(e.home, "bridge.json"), mode)
	}
	for _, c := range []struct{ cfg, want string }{
		{`{"listen":"0.0.0.0:0","servers":{}}`, "allowed_hosts"},
		{`{"listen":"127.0.0.1:0","servers":{"x":{}}}`, "exactly one"},
		{`{"listen":"127.0.0.1:0","servers":{"x":{"upstream":"http://u:p@h/"}}}`, "without credentials"},
		{`{"listen":"127.0.0.1:0","bogus":1}`, "unknown field"},
	} {
		write(c.cfg, 0o600)
		if out, err := e.cli("serve"); err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: want error %q, got %v %s", c.cfg, c.want, err, out)
		}
	}
	write(`{"listen":"127.0.0.1:0","servers":{}}`, 0o666)
	if out, err := e.cli("serve"); err == nil || !strings.Contains(out, "writable") {
		t.Errorf("world-writable config accepted: %s", out)
	}
}

func TestServeContainerHost(t *testing.T) {
	e := newEnv(t)
	os.MkdirAll(e.home, 0o700)
	cfg := `{"listen":"127.0.0.1:0","allowed_hosts":["gunter"],"servers":{}}`
	os.WriteFile(filepath.Join(e.home, "bridge.json"), []byte(cfg), 0o600)
	cmd := exec.Command(gunterBin, "serve")
	cmd.Env = e.environ()
	buf := &syncBuf{}
	cmd.Stderr = buf
	cmd.Start()
	defer func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() }()
	var base string
	waitFor(t, "serve", 10*time.Second, func() bool {
		m := servingRe.FindStringSubmatch(buf.String())
		if m != nil {
			base = m[1]
		}
		return m != nil
	})
	tok, _ := os.ReadFile(filepath.Join(e.home, "admin-token"))
	port := base[strings.LastIndex(base, ":")+1:]
	for host, want := range map[string]int{"gunter:" + port: 200, "evil.example:" + port: 403, "gunter:1": 403} {
		req, _ := http.NewRequest("GET", base+"/v1/health", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("Host %s: got %d want %d", host, resp.StatusCode, want)
		}
	}
}

func TestServeAuditAPI(t *testing.T) {
	e := newEnv(t)
	app := copyVulnapp(t)
	root := filepath.Dir(app)
	s := e.startServeWith(map[string]any{"servers": map[string]any{}, "project_roots": []string{root}})
	ctx := context.Background()
	if _, err := s.admin.Audit(ctx, t.TempDir()); err == nil {
		t.Fatal("audit outside project_roots accepted")
	}
	if _, err := s.admin.Audit(ctx, root+"/../"); err == nil {
		t.Fatal("audit of a parent of project_roots accepted")
	}
	rep, err := s.admin.Audit(ctx, app)
	if err != nil || !strings.Contains(string(rep), "idor-lookup") {
		t.Fatalf("audit: %v %.200s", err, rep)
	}
	p, err := s.admin.AuditPrompt(ctx, app)
	if err != nil || !strings.Contains(p, "GA-06") {
		t.Fatalf("prompt: %v", err)
	}
	k, err := s.admin.Knowledge(ctx, "audit-checklist")
	if err != nil || !strings.Contains(k, "GA-18") {
		t.Fatalf("knowledge: %v", err)
	}
}
