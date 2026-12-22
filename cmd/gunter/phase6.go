package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/dynamic"
	"github.com/saltbe-dev/gunter/internal/fix"
	"github.com/saltbe-dev/gunter/internal/pentest"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/vendor"
	"github.com/saltbe-dev/gunter/knowledge"
)

func registerPhase6(svc *serve.Service, home state.Home, runner *auditrun.Runner) {
	st := vendor.Store{Dir: home.VendorsDir()}
	load := func(w http.ResponseWriter, r *http.Request) (*vendor.Assessment, bool) {
		a, err := st.Load(r.PathValue("id"))
		if errors.Is(err, vendor.ErrNotFound) {
			serve.Error(w, http.StatusNotFound, err.Error())
			return nil, false
		}
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return nil, false
		}
		return a, true
	}
	svc.Handle("GET /v1/vendors", func(w http.ResponseWriter, r *http.Request) {
		all, err := st.List()
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		type row struct {
			*vendor.Assessment
			Summary vendor.Summary `json:"summary"`
		}
		out := []row{}
		for _, a := range all {
			out = append(out, row{a, a.Summarize()})
		}
		serve.WriteJSON(w, out)
	})
	// POST /v1/vendors {"name", "domain"}
	svc.Handle("POST /v1/vendors", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Name, Domain string }
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		a, err := vendor.New(body.Name, body.Domain, nowUTC())
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, err := st.Load(a.Slug); err == nil {
			serve.Error(w, http.StatusConflict, "assessment already exists")
			return
		}
		if err := st.Save(a); err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		serve.WriteJSON(w, a)
	})
	svc.Handle("GET /v1/vendors/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a, ok := load(w, r); ok {
			serve.WriteJSON(w, struct {
				*vendor.Assessment
				Summary vendor.Summary `json:"summary"`
			}{a, a.Summarize()})
		}
	})
	svc.Handle("GET /v1/vendors/{id}/prompt", func(w http.ResponseWriter, r *http.Request) {
		if a, ok := load(w, r); ok {
			pack, _ := knowledge.Get("vendor-due-diligence")
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			io.WriteString(w, a.Prompt(pack))
		}
	})
	svc.Handle("GET /v1/vendors/{id}/report", func(w http.ResponseWriter, r *http.Request) {
		if a, ok := load(w, r); ok {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			io.WriteString(w, a.Markdown())
		}
	})
	svc.Handle("POST /v1/vendors/{id}/import", func(w http.ResponseWriter, r *http.Request) {
		a, ok := load(w, r)
		if !ok {
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		warnings, err := a.Import(b, nowUTC())
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := st.Save(a); err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		if warnings == nil {
			warnings = []string{}
		}
		serve.WriteJSON(w, map[string]any{"warnings": warnings, "summary": a.Summarize()})
	})
	registerPhase65(svc, home, runner)
}

// registerPhase65 adds the fix flow. Brine opens the sessions Gunter asks
// for (requests "fix_session"), shows "fix_ready" for approval and calls
// approve only after the user said yes.
func registerPhase65(svc *serve.Service, home state.Home, runner *auditrun.Runner) {
	m := fixManager(home, runner)
	m.PentestConfig = svc.File().PentestConfig()
	m.Pentest = pentest.BrineExecutor{Queue: m.Queue}
	inRoots := func(w http.ResponseWriter, p string) (string, bool) {
		abs, ok := svc.InRoots(p)
		if !ok || p == "" || len(svc.File().ProjectRoots) == 0 {
			serve.Error(w, http.StatusForbidden, "path is outside project_roots")
			return "", false
		}
		return abs, true
	}
	job := func(w http.ResponseWriter, j *fix.Job, err error) {
		switch {
		case errors.Is(err, fix.ErrNotFound):
			serve.Error(w, http.StatusNotFound, err.Error())
		case errors.Is(err, fix.ErrInconclusive):
			serve.Error(w, http.StatusUnprocessableEntity, err.Error())
		case err != nil:
			serve.Error(w, http.StatusBadRequest, err.Error())
		default:
			serve.WriteJSON(w, j)
		}
	}
	// GET /v1/fix[?path=PROJECT]
	svc.Handle("GET /v1/fix", func(w http.ResponseWriter, r *http.Request) {
		pid := ""
		if p := r.URL.Query().Get("path"); p != "" {
			abs, ok := inRoots(w, p)
			if !ok {
				return
			}
			pr, _, err := runner.Project(abs)
			if err != nil {
				serve.Error(w, http.StatusBadRequest, err.Error())
				return
			}
			pid = pr.ID
		}
		jobs, err := m.List(pid)
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		if jobs == nil {
			jobs = []*fix.Job{}
		}
		serve.WriteJSON(w, jobs)
	})
	// POST /v1/fix/mode?path=PROJECT {"mode": "find"|"fix"}
	svc.Handle("POST /v1/fix/mode", func(w http.ResponseWriter, r *http.Request) {
		abs, ok := inRoots(w, r.URL.Query().Get("path"))
		if !ok {
			return
		}
		var body struct{ Mode string }
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		if err := m.SetMode(abs, body.Mode); err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		serve.WriteJSON(w, map[string]string{"mode": body.Mode})
	})
	// POST /v1/fix?path=PROJECT {"finding": ID, "plan": {...}}
	svc.Handle("POST /v1/fix", func(w http.ResponseWriter, r *http.Request) {
		abs, ok := inRoots(w, r.URL.Query().Get("path"))
		if !ok {
			return
		}
		var body struct {
			Finding string          `json:"finding"`
			Plan    json.RawMessage `json:"plan"`
			Env     string          `json:"env"`
		}
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		opt := fix.StartOptions{}
		if len(body.Plan) > 0 {
			if _, err := dynamic.ParsePlan(body.Plan); err != nil {
				serve.Error(w, http.StatusBadRequest, err.Error())
				return
			}
			opt.Plan = savePlan(home, body.Plan)
		}
		opt.Env = body.Env
		j, err := m.Start(r.Context(), abs, body.Finding, opt)
		job(w, j, err)
	})
	svc.Handle("GET /v1/fix/{id}", func(w http.ResponseWriter, r *http.Request) {
		j, err := m.Load(r.PathValue("id"))
		job(w, j, err)
	})
	svc.Handle("GET /v1/fix/{id}/prompt", func(w http.ResponseWriter, r *http.Request) {
		j, err := m.Load(r.PathValue("id"))
		if err != nil {
			job(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		io.WriteString(w, m.Prompt(j))
	})
	// POST /v1/fix/{id}/done {"note", "target", "containers": [{"name","addr"}]}
	svc.Handle("POST /v1/fix/{id}/done", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Note       string              `json:"note"`
			Target     string              `json:"target"`
			Containers []dynamic.Container `json:"containers"`
		}
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		j, err := m.Done(r.Context(), r.PathValue("id"), fix.DoneOptions{Note: body.Note, Target: body.Target, Dynamic: dynamic.Options{Containers: body.Containers}})
		job(w, j, err)
	})
	// POST /v1/fix/{id}/approve {"by"}: only after the user approved in Brine.
	svc.Handle("POST /v1/fix/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ By string }
		readJSON(r, &body)
		j, err := m.Approve(r.PathValue("id"), "brine:"+body.By)
		job(w, j, err)
	})
	svc.Handle("POST /v1/fix/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ By, Note string }
		readJSON(r, &body)
		j, err := m.Cancel(r.PathValue("id"), "brine:"+body.By, body.Note)
		job(w, j, err)
	})
	svc.Handle("POST /v1/fix/{id}/false-positive", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ By, Note string }
		readJSON(r, &body)
		j, err := m.FalsePositive(r.PathValue("id"), "brine:"+body.By, body.Note)
		job(w, j, err)
	})
	registerPhase66(svc, home, runner, m)
}
