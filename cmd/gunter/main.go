// Command gunter is an MCP firewall: it sits between an MCP client and its
// servers and checks every tool before it gets in.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/saltbe-dev/gunter/internal/approval"
	"github.com/saltbe-dev/gunter/internal/audit"
	"github.com/saltbe-dev/gunter/internal/engine"
	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/httpproxy"
	"github.com/saltbe-dev/gunter/internal/intel"
	"github.com/saltbe-dev/gunter/internal/policy"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/stdio"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

var version = "0.1.0-dev"

const usage = `gunter — MCP firewall

Proxy:
  gunter stdio --server NAME -- COMMAND [ARGS...]   wrap a stdio MCP server
  gunter http  --server NAME --upstream URL [--listen 127.0.0.1:8931]
               [--upstream-bearer-env VAR] [--upstream-header NAME=ENVVAR]

Service (how Brine runs Gunter, in a container of its own):
  gunter serve [--config FILE]     MCP endpoints /mcp/NAME + admin API /v1 for Brine
  gunter admin-token               print the path of the admin token file

Review:
  gunter approvals                 list pending call approvals and tool reviews
  gunter approve ID | deny ID      answer a pending call (covers that call only)
  gunter tools [SERVER]            list pinned, changed and held tools
  gunter tools show SERVER TOOL    show a definition and its findings
  gunter tools approve SERVER TOOL pin the current definition
  gunter tools reject SERVER TOOL  keep the current definition blocked

Control:
  gunter kill [--server NAME] [--reason TEXT]   block all traffic now
  gunter unkill [--server NAME]
  gunter status                    kill switches, servers, pending approvals
  gunter log [-n N]                show recent log entries (metadata)
  gunter init                      create ~/.gunter with an example policy
  gunter policy check              validate the policy file
  gunter false-positive --server S --tool T [--rules R1,R2] [--note TEXT]
                                   record that a firewall block or mark was wrong
  gunter token                     print the path of the HTTP token file
  gunter version

App audit (static; the guided review runs in the CLI session):
  gunter audit run [DIR] [--no-external] [--osv DIR]   scan, track findings, write DIR/.gunter/report.md
  gunter audit prompt [DIR]        knowledge packs + findings, for the CLI session
  gunter audit import [--project DIR] REVIEW.json      merge the session's review
  gunter audit report [DIR] [--format md|json]
  gunter findings [DIR] | findings mark [--project DIR] ID fixed|false_positive|open
  gunter knowledge [list | show NAME]
  gunter osv update [--ecosystem npm,Go,PyPI]           refresh the local OSV database

Metrics:
  gunter metrics [--project DIR] [--json]   findings, time to fix, dependencies, grades, firewall, coverage

Find, fix, test again (fix sessions run in Brine; nothing is merged without approval):
  gunter fix mode [--project DIR] find|fix | start [--project DIR] [--plan P] FINDING | list
  gunter fix prompt JOB | done JOB [--note T] [--target URL] | approve JOB | cancel JOB

Pentest plugins (off by default; containers run by Brine or by you, never by Gunter):
  gunter pentest plugins | command [--env E] [--container N=IP] URL
  gunter pentest import [--project DIR] --target URL OUTPUT.jsonl

Cloud connector (optional, off by default; sends only findings and metrics):
  gunter cloud status | payload | login (key on stdin) | logout | sync

Vendor due diligence (public evidence only; no evidence = not verified):
  gunter vendor new NAME --domain DOMAIN | list | prompt ID | report ID [--format md|json]
  gunter vendor set ID ITEM STATUS [--url URL --quote TEXT] | import ID FILE

Dynamic tests (only localhost, session containers or verified domains):
  gunter target verify DOMAIN      how to prove you control a domain (DNS TXT or /.well-known/)
  gunter target check [--env E] URL   what Gunter may do against URL
  gunter dynamic run [--project DIR] [--container NAME=IP] PLAN.json

Gunter Intel (signed threat list, works offline with the last copy):
  gunter intel status | update [--url URL] | install LIST SIG
  gunter intel check [--name N] [--url U] [--package ECO:NAME@VER] [-- COMMAND...]
  gunter intel trust KEY.pub       trust a publisher key
  gunter intel keygen --out PREFIX | sign --key KEY LIST | free-channel --in FULL --out FREE

Home: $GUNTER_HOME or ~/.gunter
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	home, err := state.DefaultHome()
	if err != nil {
		fmt.Fprintln(stderr, "gunter:", err)
		return 1
	}
	cmd, rest := args[0], args[1:]
	var cerr error
	code := 0
	switch cmd {
	case "stdio":
		code, cerr = cmdStdio(home, rest, stdin, stdout, stderr)
	case "http":
		cerr = cmdHTTP(home, rest, stderr)
	case "serve":
		cerr = cmdServe(home, rest, stderr)
	case "admin-token":
		if _, cerr = adminToken(home); cerr == nil {
			fmt.Fprintln(stdout, home.AdminTokenPath())
		}
	case "approvals":
		cerr = cmdApprovals(home, stdout)
	case "approve", "deny":
		cerr = cmdDecide(home, cmd == "approve", rest, stdout)
	case "tools":
		cerr = cmdTools(home, rest, stdout)
	case "kill", "unkill":
		cerr = cmdKill(home, cmd == "kill", rest, stdout)
	case "status":
		cerr = cmdStatus(home, stdout)
	case "log":
		cerr = cmdLog(home, rest, stdout)
	case "init":
		cerr = cmdInit(home, stdout)
	case "intel":
		cerr = cmdIntel(home, rest, stdout, stderr)
	case "policy":
		cerr = cmdPolicy(home, rest, stdout)
	case "audit":
		cerr = cmdAudit(home, rest, stdout, stderr)
	case "knowledge":
		cerr = cmdKnowledge(rest, stdout)
	case "osv":
		cerr = cmdOSV(home, rest, stdout, stderr)
	case "findings":
		cerr = cmdFindings(home, rest, stdout, stderr)
	case "false-positive":
		cerr = cmdFalsePositive(home, rest, stdout, stderr)
	case "metrics":
		cerr = cmdMetrics(home, rest, stdout, stderr)
	case "cloud":
		cerr = cmdCloud(home, rest, stdin, stdout, stderr)
	case "pentest":
		cerr = cmdPentest(home, rest, stdout, stderr)
	case "fix":
		cerr = cmdFix(home, rest, stdout, stderr)
	case "vendor":
		cerr = cmdVendor(home, rest, stdout, stderr)
	case "target":
		cerr = cmdTarget(home, rest, stdout, stderr)
	case "dynamic":
		cerr = cmdDynamic(home, rest, stdout, stderr)
	case "token":
		_, cerr = ensureToken(home)
		if cerr == nil {
			fmt.Fprintln(stdout, home.TokenPath())
		}
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "gunter", version)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "gunter: unknown command %q\n\n%s", termsafe.Clean(cmd, 40), usage)
		return 2
	}
	if cerr != nil {
		fmt.Fprintln(stderr, "gunter:", termsafe.Clean(cerr.Error(), 600))
		if code == 0 {
			code = 1
		}
	}
	return code
}

func who() string {
	if u, err := user.Current(); err == nil {
		return "cli:" + u.Username
	}
	return "cli"
}

var intelStore *intel.Store

func theIntel(home state.Home) *intel.Store {
	if intelStore == nil {
		intelStore = &intel.Store{Dir: home.IntelDir()}
	}
	return intelStore
}

func newEngine(home state.Home, server string, id intel.Identity, alerts io.Writer) (*engine.Engine, error) {
	if err := state.ValidServerName(server); err != nil {
		return nil, err
	}
	if err := home.Init(); err != nil {
		return nil, err
	}
	key, err := home.Key()
	if err != nil {
		return nil, err
	}
	return engine.New(engine.Config{
		Server:   server,
		Home:     home,
		Policy:   policy.NewLoader(home.PolicyPath()),
		Approver: &approval.Local{Dir: home.ApprovalsDir()},
		Log:      &audit.Logger{Path: home.LogPath()},
		Key:      key,
		Alerts:   alerts,
		Intel:    theIntel(home),
		Identity: id,
	})
}

func cmdStdio(home state.Home, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("stdio", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "server name (used for policy and pins)")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	argv := fs.Args()
	if *server == "" || len(argv) == 0 {
		return 2, errors.New("usage: gunter stdio --server NAME -- COMMAND [ARGS...]")
	}
	eng, err := newEngine(home, *server, intel.Identity{Command: argv}, stderr)
	if err != nil {
		return 1, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return stdio.Run(ctx, eng, argv, stdin, stdout, stderr)
}

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, ",") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

func ensureToken(home state.Home) (string, error) {
	if t := os.Getenv("GUNTER_HTTP_TOKEN"); t != "" {
		if len(t) < 32 {
			return "", errors.New("GUNTER_HTTP_TOKEN must be at least 32 characters")
		}
		return t, nil
	}
	return home.EnsureToken(home.TokenPath())
}

func cmdHTTP(home state.Home, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("http", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "server name (used for policy and pins)")
	upstream := fs.String("upstream", "", "upstream MCP endpoint URL")
	listen := fs.String("listen", "127.0.0.1:8931", "loopback address to listen on")
	path := fs.String("path", "/mcp", "endpoint path")
	bearerEnv := fs.String("upstream-bearer-env", "", "env var holding a bearer token for the upstream server")
	var hdrs headerFlags
	fs.Var(&hdrs, "upstream-header", "NAME=ENVVAR: send header NAME with the value of ENVVAR upstream (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || *upstream == "" {
		return errors.New("usage: gunter http --server NAME --upstream URL [--listen 127.0.0.1:8931]")
	}
	h := http.Header{}
	if *bearerEnv != "" {
		v := os.Getenv(*bearerEnv)
		if v == "" {
			return fmt.Errorf("environment variable %s is empty", *bearerEnv)
		}
		h.Set("Authorization", "Bearer "+v)
	}
	for _, kv := range hdrs {
		name, env, ok := strings.Cut(kv, "=")
		if !ok || name == "" || env == "" {
			return fmt.Errorf("invalid --upstream-header %q (want NAME=ENVVAR)", kv)
		}
		v := os.Getenv(env)
		if v == "" {
			return fmt.Errorf("environment variable %s is empty", env)
		}
		h.Add(name, v)
	}
	token, err := ensureToken(home)
	if err != nil {
		return err
	}
	eng, err := newEngine(home, *server, intel.Identity{URL: *upstream}, stderr)
	if err != nil {
		return err
	}
	p, err := httpproxy.New(httpproxy.Config{Listen: *listen, Path: *path, Upstream: *upstream, Token: token, UpstreamHeaders: h, Log: stderr}, eng)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return p.Serve(ctx, func(addr string) {
		fmt.Fprintf(stderr, "gunter: listening on http://%s%s (token: %s)\n", addr, *path, home.TokenPath())
	})
}

func adminToken(home state.Home) (string, error) {
	if t := os.Getenv("GUNTER_ADMIN_TOKEN"); t != "" {
		if len(t) < 32 {
			return "", errors.New("GUNTER_ADMIN_TOKEN must be at least 32 characters")
		}
		return t, nil
	}
	return home.EnsureToken(home.AdminTokenPath())
}

func cmdServe(home state.Home, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", home.BridgeConfigPath(), "bridge configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := home.Init(); err != nil {
		return err
	}
	fc, err := serve.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	mcpTok, err := ensureToken(home)
	if err != nil {
		return err
	}
	admTok, err := adminToken(home)
	if err != nil {
		return err
	}
	svc, err := serve.New(serve.Config{
		File: fc, Home: home, MCPToken: mcpTok, AdminToken: admTok, Version: version, Log: stderr,
		NewEngine: func(server string) (*engine.Engine, error) {
			sc := fc.Servers[server]
			return newEngine(home, server, intel.Identity{Command: sc.Command, URL: sc.Upstream}, stderr)
		},
		Intel: theIntel(home),
	})
	if err != nil {
		return err
	}
	registerServeExtensions(svc, home)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return svc.Serve(ctx, func(addr string) {
		fmt.Fprintf(stderr, "gunter: serving on http://%s (MCP: /mcp/NAME, admin API: /v1)\n", addr)
	})
}

func cmdApprovals(home state.Home, out io.Writer) error {
	l := &approval.Local{Dir: home.ApprovalsDir()}
	reqs, err := l.List()
	if err != nil {
		return err
	}
	if len(reqs) == 0 {
		fmt.Fprintln(out, "No pending call approvals.")
	} else {
		fmt.Fprintln(out, "Pending calls (gunter approve ID / gunter deny ID):")
		for _, r := range reqs {
			left := time.Until(r.Expires).Round(time.Second)
			fmt.Fprintf(out, "  %s  %s  %s/%s  expires in %s\n", r.ID, termsafe.Clean(r.Kind, 40), termsafe.Clean(r.Server, 64), termsafe.Clean(r.Tool, 80), left)
			if r.ArgsPreview != "" {
				fmt.Fprintf(out, "      args: %s\n", termsafe.Clean(r.ArgsPreview, 300))
			}
		}
	}
	servers, err := home.Servers()
	if err != nil {
		return err
	}
	header := false
	for _, s := range servers {
		p, err := home.LoadPins(s)
		if err != nil {
			fmt.Fprintf(out, "  %s: pins unreadable (%v)\n", s, err)
			continue
		}
		for _, name := range sortedTools(p) {
			r := p.Tools[name]
			if r.Status == state.StatusChanged || r.Status == state.StatusQuarantined {
				if !header {
					fmt.Fprintln(out, "Tools waiting for review (gunter tools show SERVER TOOL):")
					header = true
				}
				fmt.Fprintf(out, "  %s/%s  %s  %s\n", s, termsafe.Clean(name, 80), r.Status, strings.Join(ruleNames(r), ", "))
			}
		}
	}
	return nil
}

func cmdDecide(home state.Home, approve bool, args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: gunter approve|deny ID")
	}
	l := &approval.Local{Dir: home.ApprovalsDir()}
	r, err := l.Get(args[0])
	if err != nil {
		return err
	}
	if err := l.Decide(args[0], approve, who()); err != nil {
		return err
	}
	verb := "Denied"
	if approve {
		verb = "Approved (this call only)"
	}
	fmt.Fprintf(out, "%s: %s %s/%s\n", verb, r.ID, termsafe.Clean(r.Server, 64), termsafe.Clean(r.Tool, 80))
	return nil
}

func sortedTools(p *state.Pins) []string {
	names := make([]string, 0, len(p.Tools))
	for n := range p.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func ruleNames(r *state.ToolRecord) []string {
	set := map[string]bool{}
	var out []string
	for _, f := range r.Findings {
		if !set[f.Rule] {
			set[f.Rule] = true
			out = append(out, f.Rule+"("+f.Severity.String()+")")
		}
	}
	return out
}

func cmdTools(home state.Home, args []string, out io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "show", "approve", "reject":
			if len(args) != 3 {
				return fmt.Errorf("usage: gunter tools %s SERVER TOOL", args[0])
			}
			return toolAction(home, args[0], args[1], args[2], out)
		}
	}
	servers, err := home.Servers()
	if err != nil {
		return err
	}
	if len(args) == 1 {
		servers = []string{args[0]}
	}
	for _, s := range servers {
		p, err := home.LoadPins(s)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s:\n", s)
		for _, name := range sortedTools(p) {
			r := p.Tools[name]
			fmt.Fprintf(out, "  %-12s %s  %s\n", r.Status, termsafe.Clean(name, 80), strings.Join(ruleNames(r), ", "))
		}
	}
	return nil
}

func toolAction(home state.Home, action, server, tool string, out io.Writer) error {
	p, err := home.LoadPins(server)
	if err != nil {
		return err
	}
	r, ok := p.Tools[tool]
	if !ok {
		return fmt.Errorf("unknown tool %q on server %q", termsafe.Clean(tool, 80), server)
	}
	switch action {
	case "show":
		fmt.Fprintf(out, "server:  %s\ntool:    %s\nstatus:  %s\nhash:    %s\npinned:  %s\n", server, termsafe.Clean(tool, 80), r.Status, r.CurrentHash, r.PinnedHash)
		if r.Status == state.StatusChanged {
			fmt.Fprintln(out, "ALERT:   tool definition changed since it was approved")
		}
		var pretty any
		if json.Unmarshal(r.Definition, &pretty) == nil {
			b, _ := json.MarshalIndent(pretty, "  ", "  ")
			fmt.Fprintln(out, "definition (untrusted, sanitized):")
			for _, line := range strings.Split(string(b), "\n") {
				fmt.Fprintf(out, "  %s\n", termsafe.Clean(line, 0))
			}
		}
		if len(r.Findings) > 0 {
			fmt.Fprintln(out, "findings:")
			for _, f := range r.Findings {
				fmt.Fprintf(out, "  - %s %s at %s: %s %s\n", f.Severity, f.Rule, termsafe.Clean(f.Where, 120), termsafe.Clean(f.Detail, 200), termsafe.Clean(f.Excerpt, 200))
			}
		}
		return nil
	case "approve":
		if err := home.ApproveDefinition(server, tool, r.CurrentHash, who()); err != nil {
			return err
		}
		if r.Status == state.StatusQuarantined && len(r.Findings) > 0 {
			// A person approved a tool the rules held: a false positive.
			_ = (&audit.Logger{Path: home.LogPath()}).Log(audit.Entry{Server: server, Tool: tool, Event: "review", Decision: "false_positive",
				Reason: "held tool approved by " + who(), Rules: ruleNames(r)})
		}
		fmt.Fprintf(out, "Pinned %s/%s at %s\n", server, termsafe.Clean(tool, 80), r.CurrentHash)
	case "reject":
		if err := home.RejectDefinition(server, tool, r.CurrentHash); err != nil {
			return err
		}
		fmt.Fprintf(out, "Rejected %s/%s at %s\n", server, termsafe.Clean(tool, 80), r.CurrentHash)
	}
	return nil
}

func cmdKill(home state.Home, kill bool, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	server := fs.String("server", "", "only this server (default: all)")
	reason := fs.String("reason", "", "why")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := home.Init(); err != nil {
		return err
	}
	scope := "all servers"
	if *server != "" {
		scope = "server " + *server
	}
	if kill {
		if err := home.Kill(*server, *reason); err != nil {
			return err
		}
		fmt.Fprintf(out, "Kill switch ON for %s. Running proxies block traffic now.\n", scope)
		return nil
	}
	if *server != "" {
		if err := state.ValidServerName(*server); err != nil {
			return err
		}
	}
	if err := home.Unkill(*server); err != nil {
		return err
	}
	fmt.Fprintf(out, "Kill switch OFF for %s.\n", scope)
	if *server == "" {
		if ks, _ := home.KillList(); len(ks) > 0 {
			fmt.Fprintf(out, "Note: %d per-server kill switch(es) still on; see gunter status.\n", len(ks))
		}
	}
	return nil
}

func cmdStatus(home state.Home, out io.Writer) error {
	fmt.Fprintf(out, "home: %s\n", home.Dir)
	if _, err := policy.NewLoader(home.PolicyPath()).Get(); err != nil {
		fmt.Fprintf(out, "policy: ERROR (every call is denied): %v\n", err)
	} else if _, err := os.Stat(home.PolicyPath()); err != nil {
		fmt.Fprintln(out, "policy: built-in defaults (no policy.json)")
	} else {
		fmt.Fprintf(out, "policy: %s ok\n", home.PolicyPath())
	}
	ks, err := home.KillList()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "kill switch: state unreadable (%v): traffic is blocked\n", err)
	}
	if len(ks) == 0 {
		fmt.Fprintln(out, "kill switch: off")
	}
	for _, k := range ks {
		fmt.Fprintf(out, "kill switch: ON for %s since %s %s\n", termsafe.Clean(k.Scope, 64), k.Since.Format(time.RFC3339), termsafe.Clean(k.Reason, 200))
	}
	servers, _ := home.Servers()
	for _, s := range servers {
		p, err := home.LoadPins(s)
		if err != nil {
			fmt.Fprintf(out, "server %s: pins unreadable\n", s)
			continue
		}
		counts := map[state.ToolStatus]int{}
		for _, r := range p.Tools {
			counts[r.Status]++
		}
		fmt.Fprintf(out, "server %s: %d pinned, %d changed, %d held, %d rejected\n", s,
			counts[state.StatusPinned], counts[state.StatusChanged], counts[state.StatusQuarantined], counts[state.StatusRejected])
	}
	reqs, _ := (&approval.Local{Dir: home.ApprovalsDir()}).List()
	fmt.Fprintf(out, "pending approvals: %d\n", len(reqs))
	return nil
}

func cmdLog(home state.Home, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	n := fs.Int("n", 20, "entries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := os.Open(home.LogPath())
	if err != nil {
		return err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > *n {
			lines = lines[1:]
		}
	}
	for _, l := range lines {
		var e audit.Entry
		if json.Unmarshal([]byte(l), &e) != nil {
			continue
		}
		fmt.Fprintf(out, "%s %s %s %s %s %s %s\n", e.Time.Format(time.RFC3339), termsafe.Clean(e.Server, 64),
			termsafe.Clean(e.Event, 20), termsafe.Clean(e.Method, 40), termsafe.Clean(e.Tool, 80), termsafe.Clean(e.Decision, 20),
			termsafe.Clean(strings.TrimSpace(e.Reason+" "+strings.Join(e.Rules, ",")), 200))
	}
	return nil
}

func cmdInit(home state.Home, out io.Writer) error {
	if err := home.Init(); err != nil {
		return err
	}
	if _, err := home.Key(); err != nil {
		return err
	}
	if _, err := os.Stat(home.PolicyPath()); errors.Is(err, os.ErrNotExist) {
		if err := fsutil.WriteFileAtomic(home.PolicyPath(), []byte(policy.Example)); err != nil {
			return err
		}
		fmt.Fprintf(out, "Wrote example policy to %s\n", home.PolicyPath())
	} else {
		fmt.Fprintf(out, "Policy already exists at %s\n", home.PolicyPath())
	}
	fmt.Fprintf(out, "Gunter home ready at %s\n", home.Dir)
	return nil
}

func cmdPolicy(home state.Home, args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "check" {
		return errors.New("usage: gunter policy check")
	}
	if _, err := os.Stat(home.PolicyPath()); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "No policy file; built-in defaults apply.")
		return nil
	}
	if _, err := policy.NewLoader(home.PolicyPath()).Get(); err != nil {
		return err
	}
	fmt.Fprintln(out, "Policy OK:", home.PolicyPath())
	return nil
}
