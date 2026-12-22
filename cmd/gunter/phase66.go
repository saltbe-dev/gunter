package main

import (
	"errors"
	"net/http"

	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/dynamic"
	"github.com/saltbe-dev/gunter/internal/fix"
	"github.com/saltbe-dev/gunter/internal/pentest"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
)

// registerPhase66 adds the pentest plugins. Gunter builds the container
// spec and queues "pentest_run"; Brine runs it and answers with the output.
func registerPhase66(svc *serve.Service, home state.Home, runner *auditrun.Runner, m *fix.Manager) {
	registerPhase7(svc, home, runner)
	svc.Handle("GET /v1/pentest/plugins", func(w http.ResponseWriter, r *http.Request) {
		type row struct {
			Name    string `json:"name"`
			License string `json:"license"`
			Enabled bool   `json:"enabled"`
		}
		out := []row{}
		for _, p := range pentest.Plugins {
			out = append(out, row{p.Name(), p.License(), svc.File().PentestConfig().Enabled})
		}
		serve.WriteJSON(w, out)
	})
	// POST /v1/pentest[?path=PROJECT] {"plugin","target","env","rate","containers":[{"name","addr"}]}
	// Blocks until Brine answered the pentest_run request (or the client
	// gives up): Brine's requests loop must run independently.
	svc.Handle("POST /v1/pentest", func(w http.ResponseWriter, r *http.Request) {
		cfg := svc.File().PentestConfig()
		if !cfg.Enabled {
			serve.Error(w, http.StatusForbidden, pentest.ErrOff.Error())
			return
		}
		var body struct {
			Plugin     string              `json:"plugin"`
			Target     string              `json:"target"`
			Env        string              `json:"env"`
			Rate       int                 `json:"rate"`
			Containers []dynamic.Container `json:"containers"`
		}
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		dir := ""
		if p := r.URL.Query().Get("path"); p != "" {
			abs, ok := svc.InRoots(p)
			if !ok {
				serve.Error(w, http.StatusForbidden, "path is outside project_roots")
				return
			}
			dir = abs
		}
		plugin, err := pentest.Get(body.Plugin)
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		scope, err := pentest.Authorize(r.Context(), body.Target, body.Env, body.Containers, dynamic.DefaultVerifier(home.VerifyDir()), false)
		if err != nil {
			serve.Error(w, http.StatusForbidden, err.Error())
			return
		}
		if body.Rate > 0 {
			scope.Rate = body.Rate
		}
		res, err := pentest.Run(r.Context(), plugin, scope, cfg, m.Pentest)
		if err != nil {
			code := http.StatusBadGateway
			if errors.Is(err, pentest.ErrOff) {
				code = http.StatusForbidden
			}
			serve.Error(w, code, err.Error())
			return
		}
		out := map[string]any{"result": res}
		if dir != "" {
			origin := scope.URL.Scheme + "://" + scope.URL.Host
			rep, err := runner.Pentest(dir, origin, plugin.Name(), nil, res.Findings)
			if err != nil {
				serve.Error(w, http.StatusInternalServerError, err.Error())
				return
			}
			out["report"] = rep
			if jobs, _ := m.AutoEnv(r.Context(), dir, "", scope.Env); len(jobs) > 0 {
				out["fix_jobs"] = jobs
			}
		}
		serve.WriteJSON(w, out)
	})
}
