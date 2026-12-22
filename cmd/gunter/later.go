package main

import (
	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
)

// registerLaterPhases adds the routes of phases 4 and later.
func registerLaterPhases(svc *serve.Service, home state.Home, runner *auditrun.Runner) {}
