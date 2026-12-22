package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/brinereq"
	"github.com/saltbe-dev/gunter/internal/dynamic"
	"github.com/saltbe-dev/gunter/internal/fix"
	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/pentest"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

const fixUsage = "usage: gunter fix mode|start|list|show|prompt|done|approve|cancel|false-positive (see gunter help)"

func fixManager(home state.Home, r *auditrun.Runner) *fix.Manager {
	return &fix.Manager{Runner: r, Queue: &brinereq.Queue{Dir: home.RequestsDir()}, Dir: home.FixDir()}
}

// autoFix opens fix jobs after a scan when the project is in "fix" mode.
func autoFix(ctx context.Context, home state.Home, r *auditrun.Runner, dir, plan string) []*fix.Job {
	if dir == "" {
		return nil
	}
	jobs, _ := fixManager(home, r).Auto(ctx, dir, plan)
	return jobs
}

// savePlan keeps a dynamic plan given inline (API) for re-tests.
func savePlan(home state.Home, raw []byte) string {
	h := sha256.Sum256(raw)
	p := filepath.Join(home.FixDir(), "plans", hex.EncodeToString(h[:8])+".json")
	if fsutil.WriteFileAtomic(p, raw) != nil {
		return ""
	}
	return p
}

func printJobs(out io.Writer, jobs []*fix.Job) {
	for _, j := range jobs {
		fmt.Fprintf(out, "Fix job %s for %s (%s): %s, branch %s\n", j.ID, j.Finding.ID, termsafe.Clean(j.Finding.Title, 80), j.Status, j.Branch)
	}
}

func cmdFix(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(fixUsage)
	}
	fs := flag.NewFlagSet("fix "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	project := fs.String("project", ".", "project directory")
	plan := fs.String("plan", "", "dynamic test plan (start)")
	note := fs.String("note", "", "what was changed, or why")
	target := fs.String("target", "", "URL of the fixed app for dynamic re-tests (done)")
	env := fs.String("env", "", "target environment for pentest findings (start)")
	pout := fs.String("pentest-output", "", "output of the plugin re-run you ran yourself (done, pentest findings)")
	var cs containerFlags
	fs.Var(&cs, "container", "NAME=IP of a session container (repeatable)")
	pos, rest := "", args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		pos, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if pos == "" && fs.NArg() == 1 {
		pos = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return errors.New(fixUsage)
	}
	if err := home.Init(); err != nil {
		return err
	}
	r, err := newRunner(home, false, nil)
	if err != nil {
		return err
	}
	m := fixManager(home, r)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	arg := func() (string, error) {
		if pos == "" {
			return "", errors.New(fixUsage)
		}
		return pos, nil
	}
	switch args[0] {
	case "mode":
		mode, err := arg()
		if err != nil {
			return err
		}
		if err := m.SetMode(*project, mode); err != nil {
			return err
		}
		fmt.Fprintf(out, "Mode %s.\n", mode)
		return nil
	case "start":
		id, err := arg()
		if err != nil {
			return err
		}
		j, err := m.Start(ctx, *project, id, fix.StartOptions{Plan: *plan, Env: *env})
		if err != nil {
			return err
		}
		printJobs(out, []*fix.Job{j})
		fmt.Fprintf(out, "Worktree: %s\nBrine was asked to open a fix session. Without Brine: gunter fix prompt %s\n", j.Worktree, j.ID)
		return nil
	case "list":
		p, _, err := r.Project(*project)
		if err != nil {
			return err
		}
		jobs, err := m.List(p.ID)
		if err != nil {
			return err
		}
		if len(jobs) == 0 {
			fmt.Fprintln(out, "No fix jobs.")
		}
		printJobs(out, jobs)
		return nil
	}
	id, err := arg()
	if err != nil {
		return err
	}
	var j *fix.Job
	switch args[0] {
	case "show":
		if j, err = m.Load(id); err != nil {
			return err
		}
		b, _ := json.MarshalIndent(j, "", "  ")
		fmt.Fprintln(out, termsafe.Clean(string(b), 1<<20))
		return nil
	case "prompt":
		if j, err = m.Load(id); err != nil {
			return err
		}
		fmt.Fprint(out, m.Prompt(j))
		return nil
	case "done":
		if *pout != "" {
			b, err := fsutil.ReadFileLimit(*pout, pentest.MaxOutput)
			if err != nil {
				return err
			}
			m.Pentest, m.PentestConfig, m.PentestLocal = fileExecutor{b}, pentest.Config{Enabled: true}, true
		}
		j, err = m.Done(ctx, id, fix.DoneOptions{Note: *note, Target: *target, Dynamic: dynamic.Options{Containers: cs}})
		if err != nil {
			return err
		}
		a := j.Attempts[len(j.Attempts)-1]
		switch j.Status {
		case fix.Ready:
			fmt.Fprintf(out, "Re-test passed (attempt %d). Diff: %s\nPR text: %s\nWaiting for the user's approval: gunter fix approve %s. Nothing was merged or pushed.\n", a.N, j.DiffPath, j.PRPath, j.ID)
		case fix.NeedHuman:
			fmt.Fprintf(out, "Re-test failed (attempt %d of %d):\n%s\nNo attempts left: a person needs to look at it.\n", a.N, j.MaxAttempts, cleanLines(a.Result))
		default:
			fmt.Fprintf(out, "Re-test failed (attempt %d of %d):\n%s\nThe result went back to the session.\n", a.N, j.MaxAttempts, cleanLines(a.Result))
		}
		return nil
	case "approve":
		if j, err = m.Approve(id, who()); err != nil {
			return err
		}
		fmt.Fprintf(out, "Approved. Finding %s closed. Merge or open a PR from branch %s (Gunter does not merge or push).\n", j.Finding.ID, j.Branch)
		return nil
	case "cancel":
		if j, err = m.Cancel(id, who(), *note); err != nil {
			return err
		}
		fmt.Fprintln(out, "Cancelled; worktree and branch removed.")
		return nil
	case "false-positive":
		if j, err = m.FalsePositive(id, who(), *note); err != nil {
			return err
		}
		fmt.Fprintf(out, "Finding %s marked as a false positive; job cancelled.\n", j.Finding.ID)
		return nil
	}
	return errors.New(fixUsage)
}

func cleanLines(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		out = append(out, "  "+termsafe.Clean(l, 400))
	}
	return strings.Join(out, "\n")
}
