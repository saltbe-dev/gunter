package main

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/saltbe-dev/gunter/internal/approval"
	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/dynamic"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
)

// registerLaterPhases adds the admin API routes of phases 4 and later.
func registerLaterPhases(svc *serve.Service, home state.Home, runner *auditrun.Runner) {
	// POST /v1/dynamic?path=PROJECT  {"plan": {...}, "containers": [{"name","addr"}]}
	// Write tests wait for approvals, which Brine answers like call approvals.
	svc.Handle("POST /v1/dynamic", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Plan       json.RawMessage     `json:"plan"`
			Containers []dynamic.Container `json:"containers"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		plan, err := dynamic.ParsePlan(body.Plan)
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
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
		res, rep, err := runner.Dynamic(r.Context(), dir, plan, dynamic.Options{
			Containers: body.Containers, Approver: &approval.Local{Dir: home.ApprovalsDir()},
		})
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if dir != "" {
			if pf := savePlan(home, body.Plan); pf != "" {
				autoFix(r.Context(), home, runner, dir, pf)
			}
		}
		serve.WriteJSON(w, map[string]any{"result": res, "report": rep})
	})
	registerPhase5(svc, home, runner)
}
