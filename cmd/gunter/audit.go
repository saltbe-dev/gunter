package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/report"
	"github.com/saltbe-dev/gunter/internal/scan"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
	"github.com/saltbe-dev/gunter/knowledge"
)

func newRunner(home state.Home, external bool, osv []string) (*auditrun.Runner, error) {
	if err := home.Init(); err != nil {
		return nil, err
	}
	key, err := home.Key()
	if err != nil {
		return nil, err
	}
	return &auditrun.Runner{Home: home, Intel: theIntel(home), Key: key, External: external, OSVDirs: osv}, nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func printSummary(out io.Writer, rep *report.Report, dir string) {
	fmt.Fprintf(out, "Grade %s: %d critical, %d high, %d medium, %d low", rep.Grade, rep.Counts["critical"], rep.Counts["high"], rep.Counts["medium"], rep.Counts["low"])
	if len(rep.FixedNow) > 0 {
		fmt.Fprintf(out, "; %d fixed since the last scan", len(rep.FixedNow))
	}
	fmt.Fprintln(out, ".")
	for _, f := range rep.Findings {
		fmt.Fprintf(out, "  %-8s %s  %s  %s\n", f.Severity, f.ID, termsafe.Clean(f.Title, 100), termsafe.Clean(f.Evidence, 160))
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(out, "note: %s\n", termsafe.Clean(n, 300))
	}
	fmt.Fprintf(out, "Report: %s/.gunter/report.md\n", dir)
}

func cmdAudit(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gunter audit run|prompt|import|report [DIR]")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("audit "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	noExt := fs.Bool("no-external", false, "do not run osv-scanner or gitleaks even if installed")
	var osv listFlag
	fs.Var(&osv, "osv", "directory with OSV advisories (repeatable; default $GUNTER_HOME/osv)")
	project := fs.String("project", ".", "project directory (import)")
	format := fs.String("format", "md", "report format: md or json (report)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	dir := "."
	if fs.NArg() > 0 && sub != "import" {
		dir = fs.Arg(0)
	}
	var osvDirs []string
	if len(osv) > 0 {
		osvDirs = osv
	}
	r, err := newRunner(home, !*noExt, osvDirs)
	if err != nil {
		return err
	}
	switch sub {
	case "run":
		rep, err := r.Static(context.Background(), dir)
		if err != nil {
			return err
		}
		printSummary(out, rep, dir)
		printJobs(out, autoFix(context.Background(), home, r, dir, ""))
		return nil
	case "prompt":
		s, err := r.Prompt(dir)
		if err != nil {
			return err
		}
		fmt.Fprint(out, s)
		return nil
	case "import":
		if fs.NArg() != 1 {
			return errors.New("usage: gunter audit import [--project DIR] REVIEW.json")
		}
		b, err := fsutil.ReadFileLimit(fs.Arg(0), 8<<20)
		if err != nil {
			return err
		}
		rep, err := r.Import(*project, b)
		if err != nil {
			return err
		}
		printSummary(out, rep, *project)
		return nil
	case "report":
		rep, err := r.Report(dir)
		if err != nil {
			return err
		}
		if *format == "json" {
			b, err := rep.JSON()
			if err != nil {
				return err
			}
			_, err = out.Write(b)
			return err
		}
		fmt.Fprint(out, rep.Markdown())
		return nil
	}
	return fmt.Errorf("unknown audit command %q", termsafe.Clean(sub, 40))
}

func cmdKnowledge(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "list" {
		for _, n := range knowledge.Names() {
			fmt.Fprintln(out, n)
		}
		return nil
	}
	if args[0] == "show" && len(args) == 2 {
		s, ok := knowledge.Get(args[1])
		if !ok {
			return fmt.Errorf("no knowledge pack %q", termsafe.Clean(args[1], 60))
		}
		fmt.Fprint(out, s)
		return nil
	}
	return errors.New("usage: gunter knowledge [list | show NAME]")
}

func cmdOSV(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "update" {
		return errors.New("usage: gunter osv update [--ecosystem npm,Go,PyPI]")
	}
	fs := flag.NewFlagSet("osv update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ecos := fs.String("ecosystem", strings.Join(scan.OSVEcosystems, ","), "ecosystems to download")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := home.Init(); err != nil {
		return err
	}
	for _, e := range strings.Split(*ecos, ",") {
		e = strings.TrimSpace(e)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		n, err := scan.UpdateOSV(ctx, home.OSVDir(), e)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: %w (the previous copy is kept)", e, err)
		}
		fmt.Fprintf(out, "OSV %s: %d MB\n", e, n>>20)
	}
	return nil
}

func cmdFindings(home state.Home, args []string, out, stderr io.Writer) error {
	r, err := newRunner(home, false, nil)
	if err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "mark" {
		fs := flag.NewFlagSet("findings mark", flag.ContinueOnError)
		fs.SetOutput(stderr)
		project := fs.String("project", ".", "project directory")
		note := fs.String("note", "", "why")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return errors.New("usage: gunter findings mark [--project DIR] [--note TEXT] ID fixed|false_positive|open")
		}
		p, _, err := r.Project(*project)
		if err != nil {
			return err
		}
		if err := p.Mark(fs.Arg(0), fs.Arg(1), who(), *note, time.Now().UTC()); err != nil {
			return err
		}
		if err := r.Store().Save(p); err != nil {
			return err
		}
		fmt.Fprintf(out, "Finding %s marked %s.\n", fs.Arg(0), fs.Arg(1))
		return nil
	}
	dir := "."
	if len(args) > 0 {
		dir = args[0]
	}
	p, _, err := r.Project(dir)
	if err != nil {
		return err
	}
	for _, t := range sortedTracked(p) {
		fmt.Fprintf(out, "%-14s %-8s %s  %s  first seen %s\n", t.Status, t.Severity, t.ID, termsafe.Clean(t.Title, 100), t.FirstSeen.Format("2006-01-02"))
	}
	return nil
}

func sortedTracked(p *findings.Project) []*findings.Tracked {
	var out []*findings.Tracked
	for _, t := range p.Findings {
		out = append(out, t)
	}
	fs := make([]findings.Finding, len(out))
	idx := map[string]*findings.Tracked{}
	for i, t := range out {
		fs[i] = t.Finding
		idx[t.ID] = t
	}
	findings.Sort(fs)
	res := make([]*findings.Tracked, len(fs))
	for i, f := range fs {
		res[i] = idx[f.ID]
	}
	return res
}
