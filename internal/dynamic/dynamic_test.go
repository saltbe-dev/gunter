package dynamic

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saltbe-dev/gunter/internal/approval"
)

type recorder struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (rc *recorder) server(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.mu.Lock()
		rc.reqs = append(rc.reqs, r.Clone(context.Background()))
		rc.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
		}
		w.Write([]byte("ok"))
	}))
	t.Cleanup(s.Close)
	return s
}

type yes struct{ asked int }

func (y *yes) Ask(ctx context.Context, r approval.Request) (approval.Decision, error) {
	y.asked++
	return approval.Decision{ID: r.ID, Approved: true, ArgsHash: r.ArgsHash}, nil
}

type no struct{}

func (no) Ask(ctx context.Context, r approval.Request) (approval.Decision, error) {
	return approval.Decision{Approved: false, ArgsHash: r.ArgsHash}, nil
}

func fakeVerifier(t *testing.T, ip string, txt map[string]string) *Verifier {
	return &Verifier{
		Dir: t.TempDir(),
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		},
		LookupTXT: func(ctx context.Context, name string) ([]string, error) {
			if v, ok := txt[name]; ok {
				return []string{v}, nil
			}
			return nil, errors.New("no record")
		},
	}
}

// everything is a plan that would exercise every category.
func everything(target string) *Plan {
	return &Plan{Format: PlanFormat, Target: target,
		Auth: &Auth{Login: Endpoint{Method: "POST", Path: "/login", Form: map[string]string{"user": "{username}", "password": "{password}"}},
			Users: []User{{Name: "a", Username: "a", PasswordEnv: "PW"}, {Name: "b", Username: "b", PasswordEnv: "PW"}}},
		Endpoints:  []Endpoint{{Method: "GET", Path: "/api/items", Params: map[string]string{"q": "x"}}},
		Objects:    []Object{{Path: "/api/orders/1", Owner: "a"}},
		Writes:     []Endpoint{{Method: "POST", Path: "/api/profile", Form: map[string]string{"email": "x@example.invalid"}}},
		SSRF:       []Endpoint{{Method: "GET", Path: "/api/fetch", Param: "url"}},
		BruteForce: &BruteForce{User: "a", Attempts: 3},
		Rate:       20,
	}
}

func port(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Port() }

func TestUnverifiedDomainGetsPassiveOnly(t *testing.T) {
	rc := &recorder{}
	s := rc.server(t)
	// unverified.test resolves to the recording server on 127.0.0.1: a name
	// pointing at loopback is still a remote, unverified target.
	v := fakeVerifier(t, "127.0.0.1", nil)
	ap := &yes{}
	res, err := Run(context.Background(), everything("http://unverified.test:"+port(s)+"/"),
		Options{Verifier: v, Approver: ap, Getenv: func(string) string { return "pw" }})
	if err != nil {
		t.Fatal(err)
	}
	if res.Auth != AuthUnverified {
		t.Fatalf("auth %s", res.Auth)
	}
	if len(rc.reqs) != 1 {
		t.Fatalf("unverified target got %d requests: %v", len(rc.reqs), res.Requests)
	}
	r := rc.reqs[0]
	if r.Method != "GET" || r.URL.RequestURI() != "/" || r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" {
		t.Fatalf("not a plain GET: %s %s %v", r.Method, r.URL, r.Header)
	}
	if ap.asked != 0 {
		t.Fatal("approval asked for an unverified target")
	}
	for _, c := range []string{"cors", "sqli", "idor", "ssrf", "csrf", "brute-force"} {
		found := false
		for _, s := range res.Skipped {
			if strings.HasPrefix(s, c+": target not verified") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s not skipped: %v", c, res.Skipped)
		}
	}
	// passive checks still report what the normal answer shows
	if len(res.Findings) == 0 {
		t.Fatal("passive checks found nothing")
	}
}

func TestVerifiedDomainAndProduction(t *testing.T) {
	rc := &recorder{}
	s := rc.server(t)
	v := fakeVerifier(t, "10.0.0.5", nil)
	tok, err := v.Token("example.test")
	if err != nil {
		t.Fatal(err)
	}
	v.LookupTXT = func(ctx context.Context, name string) ([]string, error) {
		if name == "_gunter-verify.example.test" {
			return []string{tok}, nil
		}
		return nil, errors.New("nx")
	}
	// the verified name resolves to a private address; dial it through the
	// test server by mapping the pinned address
	tgt, err := Authorize(context.Background(), "https://app.example.test/", "", nil, v)
	if err != nil || tgt.Auth != AuthVerified || tgt.Env != EnvProduction || tgt.Writes() {
		t.Fatalf("verified: %+v %v", tgt, err)
	}
	// a verified name that resolves to loopback is refused (DNS rebinding)
	v.LookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := Authorize(context.Background(), "https://app.example.test/", "", nil, v); err == nil {
		t.Fatal("verified name pointing at loopback accepted")
	}
	// well-known file verification
	v2 := fakeVerifier(t, "10.0.0.6", nil)
	tok2, _ := v2.Token("shop.example.test")
	v2.FetchFile = func(ctx context.Context, u string) ([]byte, error) {
		if u == "https://shop.example.test/.well-known/gunter-verify.txt" {
			return []byte(tok2 + "\n"), nil
		}
		return nil, errors.New("404")
	}
	if tg, _ := Authorize(context.Background(), "https://shop.example.test/x", "staging", nil, v2); tg == nil || tg.Auth != AuthVerified || !tg.Writes() {
		t.Fatalf("well-known: %+v", tg)
	}
	// the file proves only that host, not its subdomains
	if tg, _ := Authorize(context.Background(), "https://api.shop.example.test/", "staging", nil, v2); tg.Auth != AuthUnverified {
		t.Fatal("well-known file verified a subdomain")
	}
	_ = s
}

func TestProductionIsReadOnly(t *testing.T) {
	rc := &recorder{}
	s := rc.server(t)
	ap := &yes{}
	p := everything(s.URL + "/")
	p.Env = EnvProduction
	res, err := Run(context.Background(), p, Options{Approver: ap, Getenv: func(string) string { return "pw" }})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rc.reqs {
		if r.Method != "GET" && r.URL.Path != "/login" {
			t.Fatalf("write sent to production: %s %s", r.Method, r.URL)
		}
	}
	if ap.asked != 0 {
		t.Fatal("approval asked on production")
	}
	if !strings.Contains(strings.Join(res.Skipped, "|"), "csrf: writes data; never on production") {
		t.Fatalf("skipped: %v", res.Skipped)
	}
}

func TestWritesNeedApproval(t *testing.T) {
	rc := &recorder{}
	s := rc.server(t)
	p := everything(s.URL + "/")
	res, err := Run(context.Background(), p, Options{Approver: no{}, Getenv: func(string) string { return "pw" }})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rc.reqs {
		if r.URL.Path == "/api/profile" {
			t.Fatal("write sent without approval")
		}
	}
	if !strings.Contains(strings.Join(res.Skipped, "|"), "csrf: denied") {
		t.Fatalf("skipped: %v", res.Skipped)
	}
	rc.reqs = nil
	ap := &yes{}
	res, _ = Run(context.Background(), p, Options{Approver: ap, Getenv: func(string) string { return "pw" }})
	if ap.asked != 2 {
		t.Fatalf("asked %d times", ap.asked)
	}
	var csrf bool
	for _, f := range res.Findings {
		if f.Rule == "dyn-csrf" {
			csrf = true
		}
	}
	if !csrf {
		t.Fatalf("csrf not found with approval: %v", res.Skipped)
	}
}

func TestGuardScopeRateAndRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("out of scope host reached") }))
	defer other.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusFound)
	}))
	defer s.Close()
	tg, err := Authorize(context.Background(), s.URL, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &Guard{T: tg, Rate: 10, Budget: 6}
	ctx := context.Background()
	if _, err := g.Do(ctx, Request{Method: "GET", Path: other.URL + "/"}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("absolute URL to another host: %v", err)
	}
	if _, err := g.Do(ctx, Request{Method: "GET", Path: "//evil.example/"}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("scheme-relative URL: %v", err)
	}
	start := time.Now()
	for i := 0; i < 6; i++ {
		resp, err := g.Do(ctx, Request{Method: "GET", Path: "/"})
		if err != nil || resp.Status != http.StatusFound {
			t.Fatalf("redirect followed or failed: %v %v", resp, err)
		}
	}
	if el := time.Since(start); el < 450*time.Millisecond {
		t.Fatalf("rate limit not applied: 6 requests in %v", el)
	}
	if _, err := g.Do(ctx, Request{Method: "GET", Path: "/"}); !errors.Is(err, ErrBudget) {
		t.Fatalf("budget: %v", err)
	}
	// the dialer only reaches the pinned address
	tg2 := *tg
	tg2.Addrs = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	g2 := &Guard{T: &tg2, Rate: 20}
	if _, err := g2.Do(ctx, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("dialled an address that was not pinned")
	}
	_ = net.IPv4len
}

func TestContainers(t *testing.T) {
	if tg, err := Authorize(context.Background(), "http://web:8080/", "", []Container{{Name: "web", Addr: "172.18.0.3"}}, nil); err != nil || tg.Auth != AuthContainer {
		t.Fatalf("container: %+v %v", tg, err)
	}
	if _, err := Authorize(context.Background(), "http://web:8080/", "", []Container{{Name: "web", Addr: "8.8.8.8"}}, nil); err == nil {
		t.Fatal("public address accepted as a session container")
	}
}
