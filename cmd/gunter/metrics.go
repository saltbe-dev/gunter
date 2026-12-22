package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/audit"
	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/internal/metrics"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

func cmdFalsePositive(home state.Home, args []string, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("false-positive", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "server")
	tool := fs.String("tool", "", "tool")
	rules := fs.String("rules", "", "rules that fired (comma separated)")
	note := fs.String("note", "", "why it was wrong")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || *tool == "" {
		return errors.New("usage: gunter false-positive --server S --tool T [--rules R1,R2] [--note TEXT]")
	}
	if err := state.ValidServerName(*server); err != nil {
		return err
	}
	var rs []string
	if *rules != "" {
		rs = strings.Split(*rules, ",")
	}
	if err := home.Init(); err != nil {
		return err
	}
	reason := "marked by " + who()
	if *note != "" {
		reason += ": " + *note
	}
	if err := (&audit.Logger{Path: home.LogPath()}).Log(audit.Entry{Server: *server, Tool: *tool, Event: "review", Decision: "false_positive", Reason: reason, Rules: rs}); err != nil {
		return err
	}
	fmt.Fprintln(out, "Recorded as a false positive.")
	return nil
}

// computeMetrics builds the panel for one project (dir != "") or all.
func computeMetrics(home state.Home, r *auditrun.Runner, dir string) (*metrics.Report, error) {
	var projects []*findings.Project
	if dir != "" {
		p, _, err := r.Project(dir)
		if err != nil {
			return nil, err
		}
		projects = append(projects, p)
	} else {
		ids, err := r.Store().List()
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			p, err := r.Store().Load(id)
			if err != nil {
				return nil, err
			}
			projects = append(projects, p)
		}
	}
	servers, _ := home.Servers()
	return metrics.Compute(projects, home.LogPath(), len(servers), time.Now().UTC())
}

func cmdMetrics(home state.Home, args []string, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	fs.SetOutput(stderr)
	project := fs.String("project", "", "only this project directory")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r, err := newRunner(home, false, nil)
	if err != nil {
		return err
	}
	m, err := computeMetrics(home, r, *project)
	if err != nil {
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(m, "", "  ")
		_, err := out.Write(append(b, '\n'))
		return err
	}
	printMetrics(out, m)
	return nil
}

func hours(sec float64) string {
	switch {
	case sec <= 0:
		return "–"
	case sec < 120:
		return fmt.Sprintf("%.0f s", math.Max(sec, 1))
	case sec < 2*3600:
		return fmt.Sprintf("%.0f min", sec/60)
	case sec < 48*3600:
		return fmt.Sprintf("%.1f h", sec/3600)
	}
	return fmt.Sprintf("%.1f days", sec/86400)
}

func printMetrics(out io.Writer, m *metrics.Report) {
	fmt.Fprintf(out, "Gunter metrics (%s), %s\n\n", m.Scope, m.Generated.Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(out, "Findings: %d open, %d fixed, %d false positives. Mean time to fix: %s\n\n", m.Open, m.Fixed, m.FalsePositives, hours(m.MeanTimeToFixSeconds))
	fmt.Fprintf(out, "  %-9s %5s %9s %6s %9s %15s\n", "severity", "open", "new/month", "fixed", "unfixed", "mean time to fix")
	for _, s := range findings.Severities {
		st := m.Severity[s]
		fmt.Fprintf(out, "  %-9s %5d %9d %6d %8.0f%% %15s\n", s, st.Open, st.NewThisMonth, st.Fixed, st.UnfixedRate*100, hours(st.MeanTimeToFixSeconds))
	}
	if len(m.Dependencies) > 0 {
		fmt.Fprintln(out, "\nVulnerable dependencies (open):")
		for _, d := range m.Dependencies {
			fix := ""
			if d.Fixed != "" {
				fix = ", fixed in " + d.Fixed
			}
			fmt.Fprintf(out, "  %-8s %s@%s  %s%s, open %.0f days\n", d.Severity, termsafe.Clean(d.Package, 80), termsafe.Clean(d.Version, 40), d.Advisory, fix, d.OpenDays)
		}
	}
	if len(m.Grades) > 0 {
		fmt.Fprintln(out, "\nGrades over time:")
		for _, g := range m.Grades {
			fmt.Fprintf(out, "  %s  %-8s %s  %d open  (%s)\n", g.Time.Format("2006-01-02 15:04"), g.Kind, g.Grade, g.Open, g.Project)
		}
	}
	f := m.Firewall
	fmt.Fprintf(out, "\nFirewall: %d calls, %d allowed (%d after approval), %d blocked (%d approvals denied or timed out)\n", f.Calls, f.Allowed, f.Approved, f.Blocked, f.ApprovalDenied)
	fmt.Fprintf(out, "  results marked %d, blocked %d; tools suspended %d, held %d; Gunter Intel blocks %d; false positives marked %d\n",
		f.ResultsMarked, f.ResultsBlocked, f.ToolsSuspended, f.ToolsHeld, f.IntelBlocks, f.FalsePositives)
	if len(f.BlockReasons) > 0 {
		var parts []string
		for k, v := range f.BlockReasons {
			parts = append(parts, fmt.Sprintf("%s %d", k, v))
		}
		fmt.Fprintf(out, "  blocked by: %s\n", strings.Join(sortStrings(parts), ", "))
	}
	c := m.Coverage
	fmt.Fprintf(out, "\nCoverage: %d projects audited (%d in the last 30 days, %d with dynamic tests), %d MCP servers guarded\n", c.Projects, c.ProjectsLast30d, c.DynamicTested, c.GuardedServers)
	fmt.Fprintf(out, "Not measured (needs data from outside Brine): %s\n", strings.Join(m.OutOfScope, ", "))
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}
