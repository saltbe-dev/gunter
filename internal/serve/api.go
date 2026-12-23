package serve

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/saltbe-dev/gunter/bridge"
	"github.com/saltbe-dev/gunter/internal/approval"
	"github.com/saltbe-dev/gunter/internal/audit"
	"github.com/saltbe-dev/gunter/internal/brinereq"
	"github.com/saltbe-dev/gunter/internal/policy"
	"github.com/saltbe-dev/gunter/internal/state"
)

// api is the admin API for Brine.
type api struct {
	svc  *Service
	once sync.Once
	mux  *http.ServeMux
}

func apiError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func readBody(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (a *api) home() state.Home           { return a.svc.cfg.Home }
func (a *api) approvals() *approval.Local { return &approval.Local{Dir: a.home().ApprovalsDir()} }
func (a *api) requests() *brinereq.Queue  { return &brinereq.Queue{Dir: a.home().RequestsDir()} }

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.once.Do(func() {
		m := http.NewServeMux()
		m.HandleFunc("GET /v1/health", a.health)
		m.HandleFunc("GET /v1/status", a.status)
		m.HandleFunc("GET /v1/approvals", a.listApprovals)
		m.HandleFunc("POST /v1/approvals/{id}", a.decide)
		m.HandleFunc("GET /v1/tools", a.tools)
		m.HandleFunc("POST /v1/tools/{server}/{tool}/{action}", a.reviewTool)
		m.HandleFunc("POST /v1/kill", a.kill(true))
		m.HandleFunc("POST /v1/unkill", a.kill(false))
		m.HandleFunc("GET /v1/log", a.log)
		m.HandleFunc("GET /v1/requests", a.listRequests)
		m.HandleFunc("POST /v1/requests/{id}", a.answer)
		m.HandleFunc("GET /v1/texts", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, bridge.Texts(r.URL.Query().Get("lang")))
		})
		for _, h := range a.svc.extra {
			m.HandleFunc(h.pattern, h.fn)
		}
		a.mux = m
	})
	a.mux.ServeHTTP(w, r)
}

func (a *api) healthNow() bridge.Health {
	h := bridge.Health{OK: true, Version: a.svc.cfg.Version}
	if _, err := policy.NewLoader(a.home().PolicyPath()).Get(); err != nil {
		h.PolicyError = err.Error()
	}
	if k, _ := a.home().Killed(""); k {
		h.Killed = true
	}
	if a.svc.cfg.Intel != nil {
		in := a.svc.cfg.Intel.Status()
		h.IntelVersion, h.IntelError = in.Version, in.Error
	}
	return h
}

func (a *api) health(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.healthNow()) }

func (a *api) status(w http.ResponseWriter, r *http.Request) {
	st := bridge.Status{Health: a.healthNow(), Servers: []bridge.ServerStatus{}, KillSwitches: []bridge.KillSwitch{}}
	names := map[string]bool{}
	for n := range a.svc.cfg.File.Servers {
		names[n] = true
	}
	if known, err := a.home().Servers(); err == nil {
		for _, n := range known {
			names[n] = true
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		ss := bridge.ServerStatus{Name: n, Transport: a.svc.kinds[n]}
		if _, ok := a.svc.endpoints[n]; ok {
			ss.Endpoint = "/mcp/" + n
		}
		if p, err := a.home().LoadPins(n); err == nil {
			for _, t := range p.Tools {
				switch t.Status {
				case state.StatusPinned:
					ss.Pinned++
				case state.StatusChanged:
					ss.Changed++
				case state.StatusQuarantined:
					ss.Held++
				case state.StatusRejected:
					ss.Rejected++
				}
			}
		}
		ss.Killed, _ = a.home().Killed(n)
		st.Servers = append(st.Servers, ss)
	}
	ks, _ := a.home().KillList()
	for _, k := range ks {
		st.KillSwitches = append(st.KillSwitches, bridge.KillSwitch{Scope: k.Scope, Reason: k.Reason, Since: k.Since})
	}
	if l, err := a.approvals().List(); err == nil {
		st.PendingApprovals = len(l)
	}
	if l, err := a.requests().Pending(); err == nil {
		st.PendingRequests = len(l)
	}
	writeJSON(w, st)
}

// waitParam parses ?wait=25s (at most 60 s).
func waitParam(r *http.Request) time.Duration {
	d, err := time.ParseDuration(r.URL.Query().Get("wait"))
	if err != nil || d < 0 {
		return 0
	}
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	return d
}

// longPoll calls list until it returns something, wait passes or the
// client goes away.
func longPoll[T any](ctx context.Context, wait time.Duration, list func() ([]T, error)) ([]T, error) {
	deadline := time.Now().Add(wait)
	for {
		out, err := list()
		if err != nil || len(out) > 0 || time.Now().After(deadline) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, nil
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (a *api) listApprovals(w http.ResponseWriter, r *http.Request) {
	reqs, err := longPoll(r.Context(), waitParam(r), a.approvals().List)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "cannot read approvals")
		return
	}
	out := []bridge.Approval{}
	for _, q := range reqs {
		out = append(out, bridge.Approval{ID: q.ID, Kind: q.Kind, Server: q.Server, Tool: q.Tool,
			ArgsPreview: q.ArgsPreview, Reason: q.Reason, Created: q.Created, Expires: q.Expires})
	}
	writeJSON(w, out)
}

func (a *api) decide(w http.ResponseWriter, r *http.Request) {
	var d bridge.Decision
	if err := readBody(r, &d); err != nil {
		apiError(w, http.StatusBadRequest, "invalid body")
		return
	}
	by := "brine"
	if d.By != "" {
		by = "brine:" + d.By
	}
	if err := a.approvals().Decide(r.PathValue("id"), d.Approved, by); err != nil {
		apiError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *api) tools(w http.ResponseWriter, r *http.Request) {
	servers, err := a.home().Servers()
	if err != nil {
		apiError(w, http.StatusInternalServerError, "cannot read pins")
		return
	}
	if s := r.URL.Query().Get("server"); s != "" {
		if err := state.ValidServerName(s); err != nil {
			apiError(w, http.StatusBadRequest, err.Error())
			return
		}
		servers = []string{s}
	}
	out := []bridge.Tool{}
	for _, s := range servers {
		p, err := a.home().LoadPins(s)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(p.Tools))
		for n := range p.Tools {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			t := p.Tools[n]
			bt := bridge.Tool{Server: s, Name: n, Status: string(t.Status), Hash: t.CurrentHash, PinnedHash: t.PinnedHash, Definition: t.Definition}
			for _, f := range t.Findings {
				bt.Findings = append(bt.Findings, bridge.Finding{Rule: f.Rule, Severity: f.Severity.String(), Where: f.Where, Detail: f.Detail})
			}
			out = append(out, bt)
		}
	}
	writeJSON(w, out)
}

func (a *api) reviewTool(w http.ResponseWriter, r *http.Request) {
	server, tool, action := r.PathValue("server"), r.PathValue("tool"), r.PathValue("action")
	if err := state.ValidServerName(server); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	var rv bridge.ToolReview
	if err := readBody(r, &rv); err != nil || rv.Hash == "" {
		apiError(w, http.StatusBadRequest, "body must carry the reviewed hash")
		return
	}
	var err error
	switch action {
	case "approve":
		by := "brine"
		if rv.By != "" {
			by = "brine:" + rv.By
		}
		var held *state.ToolRecord
		if p, err := a.home().LoadPins(server); err == nil {
			if t := p.Tools[tool]; t != nil && t.Status == state.StatusQuarantined && len(t.Findings) > 0 && t.CurrentHash == rv.Hash {
				held = t
			}
		}
		err = a.home().ApproveDefinition(server, tool, rv.Hash, by)
		if err == nil && held != nil {
			var rules []string
			for _, f := range held.Findings {
				rules = append(rules, f.Rule)
			}
			_ = (&audit.Logger{Path: a.home().LogPath()}).Log(audit.Entry{Server: server, Tool: tool, Event: "review",
				Decision: "false_positive", Reason: "held tool approved by " + by, Rules: rules})
		}
	case "reject":
		err = a.home().RejectDefinition(server, tool, rv.Hash)
	default:
		apiError(w, http.StatusNotFound, "unknown action")
		return
	}
	if err != nil {
		apiError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *api) kill(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var k bridge.KillRequest
		if err := readBody(r, &k); err != nil && !errors.Is(err, io.EOF) {
			apiError(w, http.StatusBadRequest, "invalid body")
			return
		}
		if k.Server != "" {
			if err := state.ValidServerName(k.Server); err != nil {
				apiError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		var err error
		if on {
			err = a.home().Kill(k.Server, k.Reason)
		} else {
			err = a.home().Unkill(k.Server)
		}
		if err != nil {
			apiError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	}
}

func (a *api) log(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("n"))
	if err != nil || n <= 0 || n > 1000 {
		n = 50
	}
	es, err := audit.Tail(a.home().LogPath(), n)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		apiError(w, http.StatusInternalServerError, "cannot read log")
		return
	}
	out := []bridge.LogEntry{}
	for _, e := range es {
		out = append(out, bridge.LogEntry{Time: e.Time, Server: e.Server, Event: e.Event, Method: e.Method,
			Tool: e.Tool, Decision: e.Decision, Reason: e.Reason, Rules: e.Rules})
	}
	writeJSON(w, out)
}

func (a *api) listRequests(w http.ResponseWriter, r *http.Request) {
	reqs, err := longPoll(r.Context(), waitParam(r), a.requests().Pending)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "cannot read requests")
		return
	}
	if reqs == nil {
		reqs = []bridge.Request{}
	}
	writeJSON(w, reqs)
}

func (a *api) answer(w http.ResponseWriter, r *http.Request) {
	var res bridge.RequestResult
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(&res); err != nil {
		apiError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := a.requests().Answer(r.PathValue("id"), res); err != nil {
		apiError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
