package main

import (
	"errors"
	"io"
	"net/http"

	"github.com/saltbe-dev/gunter/internal/auditrun"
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

func registerPhase65(svc *serve.Service, home state.Home, runner *auditrun.Runner) {}
