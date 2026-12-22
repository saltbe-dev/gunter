package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/saltbe-dev/gunter/internal/approval"
	"github.com/saltbe-dev/gunter/internal/dynamic"
	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

type containerFlags []dynamic.Container

func (c *containerFlags) String() string { return fmt.Sprint(*c) }
func (c *containerFlags) Set(v string) error {
	n, a, ok := strings.Cut(v, "=")
	if !ok || n == "" || a == "" {
		return errors.New("want NAME=IP")
	}
	*c = append(*c, dynamic.Container{Name: n, Addr: a})
	return nil
}

func cmdTarget(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: gunter target verify DOMAIN | target check [--env E] URL")
	}
	if err := home.Init(); err != nil {
		return err
	}
	v := dynamic.DefaultVerifier(home.VerifyDir())
	switch args[0] {
	case "verify":
		tok, err := v.Token(args[1])
		if err != nil {
			return err
		}
		d := strings.ToLower(args[1])
		fmt.Fprintf(out, "To let Gunter run dynamic tests against %s, prove you control it in one of two ways:\n\n", d)
		fmt.Fprintf(out, "  DNS (covers %s and its subdomains): add a TXT record\n    %s  TXT  \"%s\"\n\n", d, dynamic.TXTName(d), tok)
		fmt.Fprintf(out, "  File (covers only %s): serve over HTTPS\n    https://%s%s  containing  %s\n\n", d, d, dynamic.WellKnownPath, tok)
		fmt.Fprintf(out, "Then check with: gunter target check https://%s/\n", d)
		return nil
	case "check":
		fs := flag.NewFlagSet("target check", flag.ContinueOnError)
		fs.SetOutput(stderr)
		env := fs.String("env", "", "local, staging or production")
		var cs containerFlags
		fs.Var(&cs, "container", "NAME=IP of a session container (repeatable)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: gunter target check [--env E] URL")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		t, err := dynamic.Authorize(ctx, fs.Arg(0), *env, cs, v)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s: %s (%s), environment %s\n", t.URL, t.Auth, t.How, t.Env)
		switch {
		case !t.Active():
			fmt.Fprintln(out, "Only passive checks will run (one plain GET). Verify the domain to allow dynamic tests.")
		case !t.Writes():
			fmt.Fprintln(out, "Dynamic tests allowed, read-only (production).")
		default:
			fmt.Fprintln(out, "Dynamic tests allowed; tests that write ask for approval first.")
		}
		return nil
	}
	return fmt.Errorf("unknown target command %q", termsafe.Clean(args[0], 40))
}

func cmdDynamic(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: gunter dynamic run [--project DIR] [--container NAME=IP] [--approval-timeout 2m] PLAN.json")
	}
	fs := flag.NewFlagSet("dynamic run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	project := fs.String("project", "", "project directory to record findings in")
	timeout := fs.Duration("approval-timeout", 2*time.Minute, "how long to wait for approvals of write tests")
	var cs containerFlags
	fs.Var(&cs, "container", "NAME=IP of a session container (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: gunter dynamic run [--project DIR] PLAN.json")
	}
	b, err := fsutil.ReadFileLimit(fs.Arg(0), 1<<20)
	if err != nil {
		return err
	}
	plan, err := dynamic.ParsePlan(b)
	if err != nil {
		return err
	}
	r, err := newRunner(home, false, nil)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, rep, err := r.Dynamic(ctx, *project, plan, dynamic.Options{
		Containers: cs, Approver: &approval.Local{Dir: home.ApprovalsDir()}, ApprovalTimeout: *timeout,
		Log: func(s string) { fmt.Fprintln(stderr, "gunter:", termsafe.Clean(s, 300)) },
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Target %s: %s (%s), environment %s. %d requests.\n", res.Target, res.Auth, termsafe.Clean(res.How, 200), res.Env, len(res.Requests))
	fmt.Fprintf(out, "Ran: %s\n", strings.Join(res.Ran, ", "))
	for _, s := range res.Skipped {
		fmt.Fprintf(out, "Skipped %s\n", termsafe.Clean(s, 200))
	}
	for _, f := range res.Findings {
		fmt.Fprintf(out, "  %-8s %s  %s  %s\n", f.Severity, f.ID, termsafe.Clean(f.Title, 100), termsafe.Clean(f.Target, 160))
	}
	if rep != nil {
		fmt.Fprintf(out, "Project grade %s. Report: %s/.gunter/report.md\n", rep.Grade, *project)
		abs, _ := filepath.Abs(fs.Arg(0))
		printJobs(out, autoFix(ctx, home, r, *project, abs))
	}
	return nil
}
