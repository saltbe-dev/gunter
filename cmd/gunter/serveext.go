package main

import (
	"io"
	"net/http"

	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/knowledge"
)

// registerServeExtensions adds the admin API routes of the later phases.
func registerServeExtensions(svc *serve.Service, home state.Home) {
	runner, err := newRunner(home, true, nil)
	if err != nil {
		return
	}
	projectDir := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		p := r.URL.Query().Get("path")
		if len(svc.File().ProjectRoots) == 0 {
			serve.Error(w, http.StatusForbidden, "no project_roots configured in bridge.json")
			return "", false
		}
		abs, ok := svc.InRoots(p)
		if !ok || p == "" {
			serve.Error(w, http.StatusForbidden, "path is outside project_roots")
			return "", false
		}
		return abs, true
	}
	svc.Handle("GET /v1/knowledge", func(w http.ResponseWriter, r *http.Request) { serve.WriteJSON(w, knowledge.Names()) })
	svc.Handle("GET /v1/knowledge/{name}", func(w http.ResponseWriter, r *http.Request) {
		s, ok := knowledge.Get(r.PathValue("name"))
		if !ok {
			serve.Error(w, http.StatusNotFound, "no such knowledge pack")
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		io.WriteString(w, s)
	})
	svc.Handle("POST /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := projectDir(w, r)
		if !ok {
			return
		}
		rep, err := runner.Static(r.Context(), dir)
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		autoFix(r.Context(), home, runner, dir, "")
		serve.WriteJSON(w, rep)
	})
	svc.Handle("GET /v1/audit/prompt", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := projectDir(w, r)
		if !ok {
			return
		}
		s, err := runner.Prompt(dir)
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		io.WriteString(w, s)
	})
	svc.Handle("POST /v1/audit/import", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := projectDir(w, r)
		if !ok {
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		if err != nil {
			serve.Error(w, http.StatusBadRequest, "body")
			return
		}
		rep, err := runner.Import(dir, b)
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		serve.WriteJSON(w, rep)
	})
	svc.Handle("GET /v1/audit/report", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := projectDir(w, r)
		if !ok {
			return
		}
		rep, err := runner.Report(dir)
		if err != nil {
			serve.Error(w, http.StatusNotFound, err.Error())
			return
		}
		serve.WriteJSON(w, rep)
	})
	svc.Handle("GET /v1/projects", func(w http.ResponseWriter, r *http.Request) {
		ids, err := runner.Store().List()
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ids == nil {
			ids = []string{}
		}
		serve.WriteJSON(w, ids)
	})
	registerLaterPhases(svc, home, runner)
}
