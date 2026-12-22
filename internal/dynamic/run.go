package dynamic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/approval"
	"github.com/saltbe-dev/gunter/internal/findings"
)

// Category is one family of tests.
type Category struct {
	Name      string
	Checklist []string
	// Write marks tests that change data or state on the target: never on
	// production, and only after an approval.
	Write bool
	// Passive tests are the only ones that run on unverified targets.
	Passive bool
	run     func(r *run) error
}

var categories = []Category{
	{Name: "headers", Checklist: []string{"GA-01", "GA-02"}, Passive: true, run: (*run).headers},
	{Name: "cookies", Checklist: []string{"GA-17"}, Passive: true, run: (*run).cookies},
	{Name: "cors", Checklist: []string{"GA-18"}, run: (*run).cors},
	{Name: "sqli", Checklist: []string{"GA-04", "GA-15"}, run: (*run).sqli},
	{Name: "idor", Checklist: []string{"GA-06"}, run: (*run).idor},
	{Name: "ssrf", Checklist: []string{"GA-16"}, run: (*run).ssrf},
	{Name: "csrf", Checklist: []string{"GA-10"}, Write: true, run: (*run).csrf},
	{Name: "brute-force", Checklist: []string{"GA-08", "GA-14"}, Write: true, run: (*run).bruteForce},
}

func categoryByName(n string) (Category, bool) {
	for _, c := range categories {
		if c.Name == n {
			return c, true
		}
	}
	return Category{}, false
}

// CategoryNames lists the categories.
func CategoryNames() []string {
	var out []string
	for _, c := range categories {
		out = append(out, c.Name)
	}
	return out
}

// Options configures a run.
type Options struct {
	Verifier   *Verifier
	Containers []Container
	// Approver asks before write tests. Nil: write tests are skipped.
	Approver        approval.Approver
	ApprovalTimeout time.Duration
	// Getenv reads test account passwords (default os.Getenv).
	Getenv func(string) string
	// Recorder sees every request (tests).
	Recorder func(method, url string)
	// Log receives progress lines.
	Log func(string)
}

// Result is the outcome of a run.
type Result struct {
	Target     string             `json:"target"`
	Auth       string             `json:"authorization"`
	How        string             `json:"how"`
	Env        string             `json:"env"`
	Findings   []findings.Finding `json:"findings"`
	Ran        []string           `json:"ran"`
	Skipped    []string           `json:"skipped,omitempty"`
	Requests   []string           `json:"requests"`
	Checklist  []string           `json:"checklist"` // items covered by what ran
	Rules      []string           `json:"rules"`     // rules the categories that ran can report
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at"`
}

type run struct {
	ctx         context.Context
	plan        *Plan
	t           *Target
	g           *Guard
	opt         Options
	res         *Result
	sessions    map[string][]*http.Cookie
	seenCookies map[string]*http.Cookie // every Set-Cookie seen, by name
	first       *Response
}

// Run authorizes the target and runs the plan.
func Run(ctx context.Context, plan *Plan, opt Options) (*Result, error) {
	t, err := Authorize(ctx, plan.Target, plan.Env, opt.Containers, opt.Verifier)
	if err != nil {
		return nil, err
	}
	if opt.Getenv == nil {
		opt.Getenv = os.Getenv
	}
	if opt.Log == nil {
		opt.Log = func(string) {}
	}
	g := &Guard{T: t, Rate: plan.Rate, Budget: plan.Budget, Recorder: opt.Recorder}
	r := &run{ctx: ctx, plan: plan, t: t, g: g, opt: opt, sessions: map[string][]*http.Cookie{}, seenCookies: map[string]*http.Cookie{},
		res: &Result{Target: t.URL.String(), Auth: t.Auth, How: t.How, Env: t.Env, StartedAt: time.Now().UTC(), Findings: []findings.Finding{}}}
	opt.Log(fmt.Sprintf("target %s: %s (%s), environment %s", t.URL, t.Auth, t.How, t.Env))

	want := map[string]bool{}
	for _, c := range plan.Categories {
		want[c] = true
	}
	// The first request is a plain GET of the target: the only request an
	// unverified target ever gets.
	resp, err := g.Do(ctx, Request{Method: "GET", Path: t.URL.RequestURI()})
	if err != nil {
		return nil, fmt.Errorf("target unreachable: %w", err)
	}
	r.first = resp
	r.noteCookies(resp)
	if t.Active() && plan.Auth != nil {
		if err := r.login(); err != nil {
			r.res.Skipped = append(r.res.Skipped, "login: "+err.Error())
		}
	}
	for _, c := range categories {
		if len(want) > 0 && !want[c.Name] {
			continue
		}
		switch {
		case !t.Active() && !c.Passive:
			r.res.Skipped = append(r.res.Skipped, c.Name+": target not verified (passive checks only)")
			continue
		case c.Write && !t.Writes():
			r.res.Skipped = append(r.res.Skipped, c.Name+": writes data; never on production")
			continue
		case c.Write:
			ok, why := r.approve(c)
			if !ok {
				r.res.Skipped = append(r.res.Skipped, c.Name+": "+why)
				continue
			}
		}
		if err := c.run(r); err != nil {
			if errors.Is(err, errNotApplicable) {
				r.res.Skipped = append(r.res.Skipped, c.Name+": nothing to test in the plan")
				continue
			}
			r.res.Skipped = append(r.res.Skipped, c.Name+": "+err.Error())
			if errors.Is(err, ErrBudget) {
				break
			}
			continue
		}
		r.res.Ran = append(r.res.Ran, c.Name)
		r.res.Checklist = append(r.res.Checklist, c.Checklist...)
		r.res.Rules = append(r.res.Rules, rulesOf(c.Name)...)
	}
	r.res.Requests = g.Sent
	r.res.FinishedAt = time.Now().UTC()
	findings.Sort(r.res.Findings)
	return r.res, nil
}

var errNotApplicable = errors.New("not applicable")

func rulesOf(cat string) []string {
	switch cat {
	case "sqli":
		return []string{"dyn-sqli", "dyn-error-leak"}
	case "brute-force":
		return []string{"dyn-brute-force"}
	case "cookies":
		return []string{"dyn-cookie-flags"}
	}
	return []string{"dyn-" + cat}
}

func (r *run) approve(c Category) (bool, string) {
	if r.opt.Approver == nil {
		return false, "write test needs an approval; no approver available"
	}
	timeout := r.opt.ApprovalTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	desc := r.describeWrites(c)
	ctx, cancel := context.WithTimeout(r.ctx, timeout)
	defer cancel()
	req := approval.Request{Kind: "dynamic-write", Server: "dynamic", Tool: c.Name + " on " + r.t.URL.Host,
		ArgsHash: findings.Fingerprint("dynamic-write", r.t.URL.String(), c.Name, desc), ArgsPreview: desc,
		Reason: "this test changes data or state on " + r.t.URL.Host + " (" + r.t.Env + ")", Created: time.Now().UTC()}
	r.opt.Log("waiting for approval of the " + c.Name + " test (gunter approvals)")
	d, err := r.opt.Approver.Ask(ctx, req)
	if err != nil {
		return false, "not approved (" + err.Error() + ")"
	}
	if !d.Approved || d.ArgsHash != req.ArgsHash {
		return false, "denied"
	}
	return true, ""
}

func (r *run) describeWrites(c Category) string {
	switch c.Name {
	case "csrf":
		var s []string
		for _, w := range r.plan.Writes {
			s = append(s, method(w)+" "+w.Path)
		}
		return "cross-site requests without a token: " + strings.Join(s, ", ")
	case "brute-force":
		if bf := r.plan.BruteForce; bf != nil {
			return fmt.Sprintf("%d failed logins for test user %s on %s", attempts(bf), bf.User, r.plan.Auth.Login.Path)
		}
	}
	return c.Name
}

func method(e Endpoint) string {
	if e.Method == "" {
		return "GET"
	}
	return e.Method
}

func attempts(bf *BruteForce) int {
	if bf.Attempts <= 0 || bf.Attempts > 50 {
		return 15
	}
	return bf.Attempts
}

func (r *run) noteCookies(resp *Response) {
	for _, line := range resp.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err == nil {
			r.seenCookies[c.Name] = c
		}
	}
}

func fill(s string, u User, pw string) string {
	return strings.NewReplacer("{username}", u.Username, "{password}", pw).Replace(s)
}

func (r *run) build(e Endpoint, params map[string]string, as string) Request {
	m := method(e)
	q := url.Values{}
	for k, v := range e.Params {
		q.Set(k, v)
	}
	for k, v := range params {
		q.Set(k, v)
	}
	p := e.Path
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	req := Request{Method: m, Path: p, Header: http.Header{}}
	if len(e.Form) > 0 {
		f := url.Values{}
		for k, v := range e.Form {
			f.Set(k, v)
		}
		req.Body = []byte(f.Encode())
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if as == "" {
		as = e.As
	}
	if cs := r.sessions[as]; len(cs) > 0 {
		var parts []string
		for _, c := range cs {
			parts = append(parts, c.Name+"="+c.Value)
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	return req
}

func (r *run) login() error {
	a := r.plan.Auth
	for _, u := range a.Users {
		pw := r.opt.Getenv(u.PasswordEnv)
		if pw == "" {
			return fmt.Errorf("environment variable %s is empty", u.PasswordEnv)
		}
		e := a.Login
		e.Form = map[string]string{}
		for k, v := range a.Login.Form {
			e.Form[k] = fill(v, u, pw)
		}
		resp, err := r.g.Do(r.ctx, r.build(e, nil, "-"))
		if err != nil {
			return err
		}
		r.noteCookies(resp)
		if resp.Status >= 400 {
			return fmt.Errorf("login of %s failed (HTTP %d)", u.Name, resp.Status)
		}
		for _, line := range resp.Header.Values("Set-Cookie") {
			if c, err := http.ParseSetCookie(line); err == nil {
				r.sessions[u.Name] = append(r.sessions[u.Name], c)
			}
		}
	}
	return nil
}

func (r *run) finding(rule, checklist, title, sev, m, path, what, why, evidence, fix string) {
	target := m + " " + r.t.URL.Scheme + "://" + r.t.URL.Host + path
	r.res.Findings = append(r.res.Findings, findings.Finding{
		ID:        findings.Fingerprint(rule, r.t.URL.Scheme+"://"+r.t.URL.Host, m, path),
		Checklist: checklist, Rule: rule, Title: title, Severity: sev, Source: findings.SourceDynamic,
		Target: target, What: what, Why: why, Evidence: excerpt(evidence), Fix: fix,
	})
}

func excerpt(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// ---- categories ----

func (r *run) headers() error {
	h := r.first.Header
	var missing []string
	if h.Get("Content-Security-Policy") == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		missing = append(missing, "X-Content-Type-Options: nosniff")
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options or frame-ancestors")
	}
	if r.t.URL.Scheme == "https" && h.Get("Strict-Transport-Security") == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	if h.Get("Referrer-Policy") == "" {
		missing = append(missing, "Referrer-Policy")
	}
	if len(missing) == 0 {
		return nil
	}
	r.finding("dyn-headers", "GA-02", "Security headers missing", "low", "GET", r.t.URL.Path,
		"The response lacks: "+strings.Join(missing, ", ")+".",
		"These headers limit what injected scripts, framing and content sniffing can do.",
		fmt.Sprintf("GET %s answered %d without %s", r.t.URL.Path, r.first.Status, strings.Join(missing, ", ")),
		"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\nX-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin-when-cross-origin\nStrict-Transport-Security: max-age=31536000; includeSubDomains")
	return nil
}

var sessionName = regexp.MustCompile(`(?i)sess|auth|token|sid|jwt|login`)

func (r *run) cookies() error {
	names := make([]string, 0, len(r.seenCookies))
	for n := range r.seenCookies {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := r.seenCookies[n]
		var missing []string
		if !c.HttpOnly {
			missing = append(missing, "HttpOnly")
		}
		if !c.Secure {
			missing = append(missing, "Secure")
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode || c.SameSite == http.SameSiteNoneMode {
			missing = append(missing, "SameSite")
		}
		if len(missing) == 0 {
			continue
		}
		sev := "medium"
		if sessionName.MatchString(n) {
			sev = "high"
		}
		r.finding("dyn-cookie-flags", "GA-17", "Cookie "+n+" without "+strings.Join(missing, ", "), sev, "SET-COOKIE", "/"+n,
			fmt.Sprintf("The server sets cookie %q without %s.", n, strings.Join(missing, ", ")),
			"Without these flags the cookie can be read by injected scripts, sent over plain HTTP or attached to cross-site requests.",
			"Set-Cookie: "+n+"=<value hidden>; flags missing: "+strings.Join(missing, ", "),
			"Set-Cookie: "+n+"=<value>; Path=/; HttpOnly; Secure; SameSite=Lax")
	}
	return nil
}

const probeOrigin = "https://gunter-cors-probe.invalid"

func (r *run) cors() error {
	eps := r.plan.Endpoints
	if len(eps) == 0 {
		eps = []Endpoint{{Method: "GET", Path: r.t.URL.Path}}
	}
	seen := map[string]bool{}
	for _, e := range eps {
		if method(e) != "GET" || seen[e.Path] {
			continue
		}
		seen[e.Path] = true
		req := r.build(e, nil, firstUser(r.plan))
		req.Header.Set("Origin", probeOrigin)
		resp, err := r.g.Do(r.ctx, req)
		if err != nil {
			return err
		}
		acao, creds := resp.Header.Get("Access-Control-Allow-Origin"), strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
		switch {
		case acao == probeOrigin:
			sev := "medium"
			if creds {
				sev = "high"
			}
			r.finding("dyn-cors", "GA-18", "CORS trusts any origin", sev, "GET", e.Path,
				"The API echoes any Origin in Access-Control-Allow-Origin"+map[bool]string{true: " and allows credentials.", false: "."}[creds],
				"Any website the user visits can call this API as the user and read the answers.",
				fmt.Sprintf("Origin: %s → Access-Control-Allow-Origin: %s, Allow-Credentials: %v", probeOrigin, acao, creds),
				"Check the Origin against an allow-list before echoing it:\nif allowed[origin] { w.Header().Set(\"Access-Control-Allow-Origin\", origin); w.Header().Add(\"Vary\", \"Origin\") }")
		case acao == "*":
			r.finding("dyn-cors", "GA-18", "CORS allows any origin", "medium", "GET", e.Path,
				"The API answers with Access-Control-Allow-Origin: *.",
				"Any website can read these responses.",
				"Origin: "+probeOrigin+" → Access-Control-Allow-Origin: *",
				"Allow only the origins of your own front ends.")
		}
	}
	return nil
}

func firstUser(p *Plan) string {
	if p.Auth != nil && len(p.Auth.Users) > 0 {
		return p.Auth.Users[0].Name
	}
	return ""
}

var sqlError = regexp.MustCompile(`(?i)SQL syntax|syntax error|unterminated (quoted )?string|unclosed quotation|SQLSTATE|ORA-\d{5}|sqlite3?\.|PG::|psql:|mysql_|near "`)

func (r *run) sqli() error {
	tested := 0
	for _, e := range r.plan.Endpoints {
		if method(e) != "GET" {
			continue // read-only probes only
		}
		names := make([]string, 0, len(e.Params))
		for k := range e.Params {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, p := range names {
			v := e.Params[p]
			tested++
			base, err := r.g.Do(r.ctx, r.build(e, nil, ""))
			if err != nil {
				return err
			}
			quote, err := r.g.Do(r.ctx, r.build(e, map[string]string{p: v + "'"}, ""))
			if err != nil {
				return err
			}
			errorBased := (quote.Status >= 500 || sqlError.Match(quote.Body)) && !sqlError.Match(base.Body) && base.Status < 500
			tr, err := r.g.Do(r.ctx, r.build(e, map[string]string{p: v + "' OR '1'='1"}, ""))
			if err != nil {
				return err
			}
			fa, err := r.g.Do(r.ctx, r.build(e, map[string]string{p: v + "' AND '1'='2"}, ""))
			if err != nil {
				return err
			}
			boolean := tr.Status == 200 && fa.Status == 200 && len(tr.Body) > len(base.Body) && len(fa.Body) < len(tr.Body)
			if !errorBased && !boolean {
				continue
			}
			var kinds []string
			if errorBased {
				kinds = append(kinds, "error-based")
			}
			if boolean {
				kinds = append(kinds, "boolean-based")
			}
			sev := "high"
			if boolean {
				sev = "critical"
			}
			r.finding("dyn-sqli", "GA-04", "SQL injection in parameter "+p, sev, "GET", e.Path+"?"+p,
				fmt.Sprintf("Parameter %q of %s changes the SQL query (%s).", p, e.Path, strings.Join(kinds, ", ")),
				"An attacker can read or change any data in the database.",
				fmt.Sprintf("%s=%s → HTTP %d (%d bytes); with ' OR '1'='1 → %d bytes; with ' AND '1'='2 → %d bytes; with a lone quote → HTTP %d",
					p, v, base.Status, len(base.Body), len(tr.Body), len(fa.Body), quote.Status),
				"Use a parameterised query: db.Query(\"SELECT ... WHERE name = ?\", name)")
			if sqlError.Match(quote.Body) {
				r.finding("dyn-error-leak", "GA-15", "Database errors shown to clients", "low", "GET", e.Path+"?"+p,
					"The response contains the database error message.",
					"Error details help attackers shape injections and reveal internals.",
					fmt.Sprintf("lone quote in %s → %s", p, excerpt(string(quote.Body))),
					"Log the error on the server and answer a generic message: http.Error(w, \"internal error\", 500)")
			}
		}
	}
	if tested == 0 {
		return errNotApplicable
	}
	return nil
}

func (r *run) idor() error {
	if len(r.plan.Objects) == 0 || r.plan.Auth == nil || len(r.plan.Auth.Users) < 2 {
		return errNotApplicable
	}
	for _, o := range r.plan.Objects {
		own, err := r.g.Do(r.ctx, r.build(Endpoint{Path: o.Path}, nil, o.Owner))
		if err != nil {
			return err
		}
		if own.Status != 200 {
			continue // the owner cannot see it either: nothing to compare
		}
		for _, u := range r.plan.Auth.Users {
			if u.Name == o.Owner {
				continue
			}
			other, err := r.g.Do(r.ctx, r.build(Endpoint{Path: o.Path}, nil, u.Name))
			if err != nil {
				return err
			}
			if other.Status == 200 && string(other.Body) == string(own.Body) {
				r.finding("dyn-idor", "GA-06", "Other users' data readable by id", "high", "GET", o.Path,
					fmt.Sprintf("Test user %s can read %s, which belongs to %s.", u.Name, o.Path, o.Owner),
					"Any user can read other users' records by changing the id in the URL.",
					fmt.Sprintf("GET %s as %s → HTTP 200 with the same body the owner %s gets (%d bytes)", o.Path, u.Name, o.Owner, len(own.Body)),
					"Load the record scoped to the current user and answer 404 otherwise:\nSELECT ... FROM orders WHERE id = ? AND owner = ?")
				break
			}
		}
		anon, err := r.g.Do(r.ctx, r.build(Endpoint{Path: o.Path}, nil, "-"))
		if err != nil {
			return err
		}
		if anon.Status == 200 {
			r.finding("dyn-idor", "GA-06", "Record readable without logging in", "high", "GET", o.Path+"#anonymous",
				o.Path+" answers without authentication.",
				"Anyone on the internet can read it.",
				fmt.Sprintf("GET %s without a session → HTTP 200", o.Path),
				"Require authentication on this route before loading the record.")
		}
	}
	return nil
}

func (r *run) ssrf() error {
	if len(r.plan.SSRF) == 0 {
		return errNotApplicable
	}
	if r.t.Auth != AuthLocal {
		return errors.New("needs a canary the target can reach; only run on localhost targets")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	b := make([]byte, 8)
	rand.Read(b)
	secret := "/gunter-ssrf-" + hex.EncodeToString(b)
	hit := make(chan struct{}, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == secret {
			select {
			case hit <- struct{}{}:
			default:
			}
		}
		w.Write([]byte("gunter canary"))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	canary := "http://" + ln.Addr().String() + secret
	for _, e := range r.plan.SSRF {
		if _, err := r.g.Do(r.ctx, r.build(e, map[string]string{e.Param: canary}, "")); err != nil {
			return err
		}
		select {
		case <-hit:
			r.finding("dyn-ssrf", "GA-16", "Server fetches URLs chosen by the client", "high", method(e), e.Path+"?"+e.Param,
				fmt.Sprintf("Parameter %q makes the server request any URL.", e.Param),
				"Attackers can reach internal services and cloud metadata through the server.",
				fmt.Sprintf("%s=%s → the server requested Gunter's canary", e.Param, "http://127.0.0.1:<port>/gunter-ssrf-…"),
				"Allow only known hosts, resolve the name and refuse private, loopback and link-local addresses, and do not follow redirects.")
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

func (r *run) csrf() error {
	if len(r.plan.Writes) == 0 || firstUser(r.plan) == "" {
		return errNotApplicable
	}
	for _, w := range r.plan.Writes {
		req := r.build(w, nil, firstUser(r.plan))
		req.Header.Set("Origin", probeOrigin)
		resp, err := r.g.Do(r.ctx, req)
		if err != nil {
			return err
		}
		if resp.Status >= 200 && resp.Status < 300 {
			r.finding("dyn-csrf", "GA-10", "State change accepted from another site", "medium", method(w), w.Path,
				fmt.Sprintf("%s %s succeeds with only the session cookie and a foreign Origin.", method(w), w.Path),
				"Another website can make the logged-in user change data without knowing it.",
				fmt.Sprintf("%s %s with Origin %s and no CSRF token → HTTP %d", method(w), w.Path, probeOrigin, resp.Status),
				"Require a CSRF token (or check Origin against your own) on state-changing requests, and set SameSite=Lax on the session cookie.")
		}
	}
	return nil
}

func (r *run) bruteForce() error {
	bf := r.plan.BruteForce
	if bf == nil || r.plan.Auth == nil {
		return errNotApplicable
	}
	var user *User
	for i := range r.plan.Auth.Users {
		if r.plan.Auth.Users[i].Name == bf.User {
			user = &r.plan.Auth.Users[i]
		}
	}
	if user == nil {
		return errors.New("brute_force.user is not an auth user")
	}
	n := attempts(bf)
	blocked := 0
	for i := 0; i < n; i++ {
		e := r.plan.Auth.Login
		e.Form = map[string]string{}
		for k, v := range r.plan.Auth.Login.Form {
			e.Form[k] = fill(v, *user, fmt.Sprintf("gunter-wrong-%d", i))
		}
		resp, err := r.g.Do(r.ctx, r.build(e, nil, "-"))
		if err != nil {
			return err
		}
		if resp.Status == 429 || resp.Status == 423 || resp.Header.Get("Retry-After") != "" {
			blocked++
		}
	}
	if blocked > 0 {
		return nil
	}
	r.finding("dyn-brute-force", "GA-08", "Login has no brute-force protection", "medium", method(r.plan.Auth.Login), r.plan.Auth.Login.Path,
		fmt.Sprintf("%d wrong passwords in a row for one account were all answered normally.", n),
		"Attackers can guess passwords without being slowed down.",
		fmt.Sprintf("%d failed logins for test user %s: no 429, 423 or Retry-After", n, user.Name),
		"Limit attempts per account and per IP (for example 5 per 15 minutes), answer 429 with Retry-After, and alert on bursts.")
	return nil
}

// CategoryOfRule returns the category that reports rule, or "".
func CategoryOfRule(rule string) string {
	for _, c := range categories {
		for _, r := range rulesOf(c.Name) {
			if r == rule {
				return c.Name
			}
		}
	}
	return ""
}
