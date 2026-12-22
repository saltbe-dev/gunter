package main

import (
	"net/http"

	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
)

func registerPhase5(svc *serve.Service, home state.Home, runner *auditrun.Runner) {
	// GET /v1/metrics[?path=PROJECT]: the panel of the Gunter tab.
	svc.Handle("GET /v1/metrics", func(w http.ResponseWriter, r *http.Request) {
		dir := ""
		if p := r.URL.Query().Get("path"); p != "" {
			abs, ok := svc.InRoots(p)
			if !ok {
				serve.Error(w, http.StatusForbidden, "path is outside project_roots")
				return
			}
			dir = abs
		}
		m, err := computeMetrics(home, runner, dir)
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		serve.WriteJSON(w, m)
	})
	// GET /v1/projects/{id}: one project's findings and history.
	svc.Handle("GET /v1/projects/{id}", func(w http.ResponseWriter, r *http.Request) {
		p, err := runner.Store().Load(r.PathValue("id"))
		if err != nil || len(p.Scans) == 0 {
			serve.Error(w, http.StatusNotFound, "no such project")
			return
		}
		serve.WriteJSON(w, p)
	})
	// POST /v1/findings/{project}/{id} {"status": "false_positive"|"fixed"|"open", "by", "note"}
	svc.Handle("POST /v1/findings/{project}/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Status, By, Note string }
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		p, err := runner.Store().Load(r.PathValue("project"))
		if err != nil {
			serve.Error(w, http.StatusNotFound, err.Error())
			return
		}
		if err := p.Mark(r.PathValue("id"), body.Status, "brine:"+body.By, body.Note, nowUTC()); err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := runner.Store().Save(p); err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		serve.WriteJSON(w, map[string]string{"status": p.Findings[r.PathValue("id")].Status})
	})
	registerPhase6(svc, home, runner)
}
