package metrics

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/saltbe-dev/gunter/internal/audit"
	"github.com/saltbe-dev/gunter/internal/findings"
)

func TestCompute(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	t0 := now.Add(-72 * time.Hour)
	p := &findings.Project{ID: "app-1", Findings: map[string]*findings.Tracked{}}
	mk := func(id, sev string) findings.Finding {
		return findings.Finding{ID: id, Rule: "r-" + id, Severity: sev, Source: findings.SourceStatic}
	}
	p.Record(findings.Scan{Kind: "static", Sources: []string{findings.SourceStatic, findings.SourceDeps}, Time: t0}, []findings.Finding{
		mk("a", "high"), mk("b", "high"), mk("c", "medium"),
		{ID: "d", Rule: "vulnerable-dependency", Severity: "critical", Source: findings.SourceDeps, Package: "npm:lodash", Version: "4.17.15", Advisory: "GHSA-x", FixedVersion: "4.17.19"},
	})
	// 24h later "a" is gone: fixed after 24 h; "c" marked false positive
	p.Record(findings.Scan{Kind: "static", Sources: []string{findings.SourceStatic, findings.SourceDeps}, Time: t0.Add(24 * time.Hour)},
		[]findings.Finding{mk("b", "high"), mk("c", "medium"), p.Findings["d"].Finding})
	p.Mark("c", findings.StatusFalsePositive, "me", "", now)

	log := filepath.Join(t.TempDir(), "audit.jsonl")
	l := &audit.Logger{Path: log}
	for _, e := range []audit.Entry{
		{Event: "call", Decision: "allow"}, {Event: "call", Decision: "approved", ApprovalID: "1"},
		{Event: "call", Decision: "deny", Reason: "tool denied by policy"}, {Event: "call", Decision: "deny", Reason: "no approval before the timeout (x)", ApprovalID: "2"},
		{Event: "response", Decision: "marked"}, {Event: "definition", Decision: "changed"}, {Event: "definition", Decision: "quarantined"},
		{Event: "intel", Decision: "deny"}, {Event: "review", Decision: "false_positive"},
	} {
		l.Log(e)
	}
	m, err := Compute([]*findings.Project{p}, log, 3, now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Open != 2 || m.Fixed != 1 || m.FalsePositives != 1 {
		t.Fatalf("counts: %+v", m)
	}
	if m.MeanTimeToFixSeconds != 24*3600 || m.Severity["high"].MeanTimeToFixSeconds != 24*3600 {
		t.Fatalf("mttr: %v", m.MeanTimeToFixSeconds)
	}
	if m.Severity["high"].UnfixedRate != 0.5 {
		t.Fatalf("unfixed rate: %v", m.Severity["high"].UnfixedRate)
	}
	if len(m.Dependencies) != 1 || m.Dependencies[0].OpenDays != 3 || m.Dependencies[0].Fixed != "4.17.19" {
		t.Fatalf("deps: %+v", m.Dependencies)
	}
	if len(m.Grades) != 2 || m.Grades[0].Grade != "F" {
		t.Fatalf("grades: %+v", m.Grades)
	}
	f := m.Firewall
	if f.Calls != 4 || f.Blocked != 2 || f.Approved != 1 || f.ApprovalDenied != 1 || f.ResultsMarked != 1 || f.ToolsSuspended != 1 || f.ToolsHeld != 1 || f.IntelBlocks != 1 || f.FalsePositives != 1 {
		t.Fatalf("firewall: %+v", f)
	}
	if f.BlockReasons["policy"] != 1 || f.BlockReasons["approval timeout"] != 1 {
		t.Fatalf("reasons: %v", f.BlockReasons)
	}
	if m.Coverage.Projects != 1 || m.Coverage.GuardedServers != 3 {
		t.Fatalf("coverage: %+v", m.Coverage)
	}
	if m.Severity["critical"].NewThisMonth != 1 {
		t.Fatalf("new this month: %+v", m.Severity["critical"])
	}
	os.Remove(log)
	if _, err := Compute(nil, log, 0, now); err != nil {
		t.Fatal("missing log must not fail")
	}
}
