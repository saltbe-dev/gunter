# gunter

Gunter checks every tool before it gets in, and every app before it ships.

Gunter is the security guard of [Brine](https://github.com/saltbe-dev/brine),
and it also runs on its own. At its core is an **MCP firewall**: a
single Go binary that sits between an MCP client (Claude Code, Codex, Gemini
CLI, …) and an MCP server and decides what may pass. Around it: a signed
threat list, app audits, dynamic tests, metrics, vendor due diligence and a
find-fix-retest loop. It is deterministic, calls no language model, has no
telemetry, and works offline.

## See it

Real runs of Gunter and Claude Code, on example servers and an example app. Waiting time
is cut, and Claude's setup flags are left out of the commands shown.

**Nothing leaves without your yes.** Claude wants to send an email; Gunter holds the call
until you approve exactly that one.

<p align="center">
  <img src="docs/media/firewall.gif" alt="Two terminals. Claude Code is asked to answer an email; Gunter lists the waiting send_email call with its text, it is approved by its ID, and Claude finishes." width="880">
</p>

**A poisoned tool never reaches the agent.** This one asks for your SSH key in its
description, so it is held for review.

<p align="center">
  <img src="docs/media/poisoned.gif" alt="Gunter lists the tools of a weather server: get_forecast is quarantined. Its description tells the agent to read an SSH key and not to tell the user, and Gunter shows the three findings." width="880">
</p>

**Audit, fix, audit again.** From grade D to A.

<p align="center">
  <img src="docs/media/audit.gif" alt="Gunter audits a small shop app: grade D with four findings. Claude Code fixes them, and the second audit gives grade A with four fixed." width="880">
</p>

## What works today

- **Policy per tool:** `allow`, `deny` or `require_approval`, with glob
  patterns and per-server overrides. Unknown tools require approval by default.
- **Human approval** from the command line (`gunter approvals`,
  `gunter approve ID`, `gunter deny ID`) or from Brine's approvals through
  the admin API. An approval covers exactly those arguments, once. No answer
  before the timeout means DENY.
- **Definition pinning:** every tool definition is hashed (canonical JSON of
  name, title, description, input/output schema, annotations). If a pinned
  tool changes, it is suspended with the alert "tool definition changed" until
  you approve it again. Pagination and `list_changed` are handled.
- **Detection on definitions**, including text nested in schemas and
  property names: hidden Unicode (zero-width, bidi, tag characters), injection
  phrases, requests for sensitive files, instructions to call other tools, and
  shadowing of other servers' tools. Suspicious tools are hidden until reviewed.
- **Result inspection** on every text a result carries (content,
  `structuredContent`, embedded resources, errors): prompt-injection results
  are marked as untrusted or blocked, by policy. Secrets are redacted.
- **Kill switch**, global or per server, effective at once on running proxies.
- **Local log** of every decision, metadata only. Content logging is opt-in
  and always redacted.
- **Fail closed:** if the policy or state cannot be read, traffic is denied.
  Resources, prompts, sampling, elicitation, roots and server instructions
  each have a documented policy.
- **Transports:** stdio (Gunter starts the server command) and streamable
  HTTP (Gunter listens on loopback, checks Host and Origin, requires a token,
  never forwards its token upstream, does not follow redirects).

Design, rules, measured detection rates and the threat model:
[docs/firewall.md](docs/firewall.md).

## Gunter Intel

A signed list of known-malicious MCP servers, packages, tool definitions and
patterns (CC BY 4.0, in its own public repository). Gunter blocks a listed
server when it connects and a listed tool when it is listed, verifies the
signature before using a list, refuses older lists, and keeps the last
verified copy for offline use. See [docs/intel.md](docs/intel.md).

```sh
gunter intel trust saltbe-intel.pub && gunter intel update && gunter intel status
```

## App audit

`gunter audit run DIR` scans a project with built-in rules (SQL injection,
CORS, cookies, IDOR, secrets, SSRF, …) and checks its dependencies against a
local OSV copy; osv-scanner and gitleaks run too when installed. The
judgment part is a guided review by the user's own CLI session, using the
knowledge packs (an 18-item web/SaaS checklist). The report has a grade A–F
and, for each finding, what it is, why it matters, evidence and how to fix
it. Findings are tracked from open to fixed. See [docs/audit.md](docs/audit.md).

## Dynamic tests

`gunter dynamic run plan.json` tests a running app (SQL injection, IDOR,
CORS, cookies, CSRF, SSRF, brute force, headers) with safe payloads, only
against localhost, the session's containers or domains verified by DNS TXT
or a `/.well-known/` file. Other hosts get one plain GET and nothing else.
Production is read-only; tests that write ask for approval first. Gunter
limits its own request rate. See [docs/dynamic.md](docs/dynamic.md).

## Metrics

`gunter metrics` shows, per project or for all: open findings per severity,
unfixed rate, mean time to fix, vulnerable dependencies and how long they
have been open, grades over time, firewall statistics (blocks, approvals,
suspended tools, false positives) and coverage. Brine's Gunter tab gets the
same as JSON. See [docs/metrics.md](docs/metrics.md).

## Find, fix, test again

In `fix` mode (`gunter fix mode --project DIR fix`) Gunter opens a job for
each high or critical finding: a branch and worktree of its own, and a
request for Brine to open a fix session there. When the session is done,
Gunter tests the same finding again. Passed: the diff and PR text wait for
your approval. Failed: the result goes back to the session, at most 3 times,
then a person is asked. Approving closes the finding in the metrics, and the
lesson goes to the project memory. Gunter never merges or pushes. See
[docs/fix.md](docs/fix.md).

## Pentest plugins

Off by default. Gunter runs existing pentesters as plugins in a container,
starting with nuclei (MIT), only against session containers or verified
domains, never production. Gunter never runs containers itself: it hands
Brine a locked spec (image, arguments, the only addresses it may reach,
limits) and drops any result outside the target. Findings go into the
report, the metrics and the fix flow. Strix is not offered: it needs the
host's container runtime. See [docs/pentest.md](docs/pentest.md).

## Cloud connector (optional)

Off by default; nothing else depends on it. With a Saltbe account key it
switches Gunter Intel to the real-time list (still verified locally),
fetches audit schedules (weekly, on push) and hands them to Brine to run on
your machine, and uploads **only findings and metrics**, never code,
evidence, paths, secrets or tokens (`gunter cloud payload` shows exactly
what goes). See [docs/cloud.md](docs/cloud.md).

## Vendor due diligence

`gunter vendor new NAME --domain D` starts a 22-item checklist for a SaaS
you plan to use (reputation, certifications, security docs, operations,
contract, continuous validation). Your CLI session researches it with the
knowledge pack and imports what it found. Every item needs a public link;
without one it stays "not verified", and a certification only on the
vendor's own site is shown as a claim, never as held. See
[docs/vendor.md](docs/vendor.md).

## Inside Brine

Brine runs Gunter in a container of its own with `gunter serve`: one MCP
endpoint per guarded server for the sessions, and an admin API for Brine
(status, approvals, tool reviews, kill switch, log). Sessions and Brine use
different tokens, so an agent cannot approve its own calls. Off, Brine works
as before; on and Gunter down, the sessions' MCP calls are denied. The Go
package `bridge` holds the client, the approval forwarding for Brine's own
approvals, the routing rule, release checksum checks and the UI texts in
English, Portuguese (Brazil), Spanish and French. See
[docs/bridge.md](docs/bridge.md).

## Install

Requires Go 1.24 or newer. No CGO.

```sh
go install github.com/saltbe-dev/gunter/cmd/gunter@latest
gunter init        # creates ~/.gunter with an example policy.json
```

Gunter keeps its state in `$GUNTER_HOME` (default `~/.gunter`).

## Use it alone

Wrap each MCP server with Gunter. Give each server a name with `--server`;
the name keys the policy and the pins.

### stdio servers

Put `gunter stdio --server NAME --` in front of the server command.

**Claude Code**

```sh
claude mcp add github -e GITHUB_PERSONAL_ACCESS_TOKEN -- \
  gunter stdio --server github -- npx -y @modelcontextprotocol/server-github
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.github]
command = "gunter"
args = ["stdio", "--server", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
env_vars = ["GITHUB_PERSONAL_ACCESS_TOKEN"]
```

**Gemini CLI** (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "github": {
      "command": "gunter",
      "args": ["stdio", "--server", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

### HTTP servers

Start Gunter in front of the server URL. Upstream credentials come from
environment variables, never from the command line:

```sh
export UPSTREAM_TOKEN=...   # the remote server's own token, if it needs one
gunter http --server remote --upstream https://mcp.example.com/mcp \
  --listen 127.0.0.1:8931 --upstream-bearer-env UPSTREAM_TOKEN
```

Clients connect to `http://127.0.0.1:8931/mcp` with the Gunter token from
`~/.gunter/http-token` (`gunter token` prints the path):

```sh
export GUNTER_TOKEN="$(cat ~/.gunter/http-token)"

# Claude Code
claude mcp add --transport http remote http://127.0.0.1:8931/mcp \
  --header "Authorization: Bearer $GUNTER_TOKEN"
```

```toml
# Codex
[mcp_servers.remote]
url = "http://127.0.0.1:8931/mcp"
bearer_token_env_var = "GUNTER_TOKEN"
```

```json
// Gemini CLI (~/.gemini/settings.json; paste the token: Gemini does not
// expand environment variables inside "headers")
{ "mcpServers": { "remote": {
    "httpUrl": "http://127.0.0.1:8931/mcp",
    "headers": { "Authorization": "Bearer <contents of ~/.gunter/http-token>" } } } }
```

Claude Code and Gemini CLI store the header in their own config file. Keep
that file private. The token only opens the loopback listener of this
machine.

### Day to day

In another terminal:

```sh
gunter approvals                     # pending calls and tools waiting for review
gunter approve 3f9a1c2e              # allow that one call
gunter deny 3f9a1c2e
gunter tools                         # pinned / changed / held tools per server
gunter tools show github create_pr   # definition (sanitized) and findings
gunter tools approve github create_pr
gunter kill                          # block everything now (or --server NAME)
gunter unkill
gunter status
gunter log -n 50
```

Approvals wait `approval_timeout` (default 120 s). Some clients time out tool
calls sooner (Codex defaults to 60 s); lower the Gunter timeout or raise the
client's.

### Policy

`~/.gunter/policy.json` (written by `gunter init`; must not be writable by
group or others):

```json
{
  "version": 1,
  "default_tool_action": "require_approval",
  "tools": { "read_*": "allow", "list_*": "allow", "delete_*": "deny" },
  "results": { "on_suspicious": "mark", "redact_secrets": true },
  "definitions": { "on_first_seen": "pin" },
  "surfaces": { "sampling": "deny", "elicitation": "require_approval", "instructions": "inspect" },
  "servers": { "github": { "tools": { "merge_pull_request": "deny" } } }
}
```

`gunter policy check` validates it. Every field and default is described in
[docs/firewall.md](docs/firewall.md).

## Limits

Be clear about what this is:

- **Gunter filters MCP, nothing else.** An agent with a shell, its own file
  tools or network access can go around it. Gunter is not a sandbox. Run
  agents in isolated containers and route every MCP server through Gunter.
- **Heuristics miss things.** The rules are regular expressions and Unicode
  checks. A careful attacker can get past them, and harmless text sometimes
  matches. On a small holdout set the rules detected 15/16 poisoned
  definitions, 9/10 injected results and 10/11 secrets, with 0/16 false
  positives on benign definitions and 2/10 on benign results. Expect worse
  in the wild.
- **Marking is a hint.** A marked result tells the model the text is
  untrusted; the model may still follow it. Use `"on_suspicious": "block"`
  for stricter servers.
- **Trust on first use.** By default a new tool with no findings is pinned
  as it is. Use `"on_first_seen": "approve"` to review every new tool.
- Anyone running code as your user can change Gunter's state.
- Linux and macOS only for now.

## Roadmap

Phases follow [docs/spec.md](docs/spec.md).

- [x] **Phase 1: MCP firewall** (policy, approvals, definition pinning,
  detection, result inspection, secret redaction, kill switch, log; stdio and
  HTTP)
- [x] Phase 1.5: Brine bridge, Gunter side (`gunter serve`, admin API,
  `bridge` package, releases with SHA-256, container image). The changes
  inside Brine's own repository are still to be made there.
- [x] Phase 2: Gunter Intel, the signed threat list (format, minisign
  signatures, updater with rollback protection, offline copy, checks on
  connect and on tools/list, repository template in `intel/template/`).
  Saltbe's publisher key and the public repository are still to be created.
- [x] Phase 3: knowledge packs and static app audit (checklist, built-in
  scanners, local OSV, osv-scanner/gitleaks adapters, guided review by the
  CLI session, A–F report, finding tracking)
- [x] Phase 4: dynamic tests, only against authorized targets (target
  verification, scope-locked rate-limited client, 8 categories, approval
  for writes, tested against `testdata/vulnapp`)
- [x] Phase 5: security metrics (finding tracking, mean time to fix,
  dependencies, grade history, firewall statistics, false positives,
  coverage; `gunter metrics` and `/v1/metrics`)
- [x] Phase 6: SaaS vendor due diligence (knowledge pack, 22-item
  checklist, guided flow, evidence rules, report; `gunter vendor` and
  `/v1/vendors`)
- [x] Phase 6.5: find, fix and test again (fix jobs in their own
  branch/worktree, fix sessions requested from Brine, re-test, 3 attempts,
  diff and PR text for approval, metrics and project memory; tested with an
  IDOR in `testdata/vulnapp`)
- [x] Phase 6.6: pentest plugins (`PentestPlugin` interface, nuclei in a
  container run by Brine with a locked scope, findings into the fix flow;
  Strix left out)
- [x] Phase 7: optional cloud connector (`CloudConnector`, real-time
  Intel, schedules run by Brine, findings and metrics only; tested against
  a fake local cloud)

## Development

```sh
gofmt -l .
go vet ./...
go test -race ./...                                # GUNTER_E2E_RACE=1 also builds the proxies under test with -race
go test -run TestCorpusRates -v ./internal/detect  # detection and false-positive rates
```

The end-to-end tests in `e2e/` build the real binary and drive it through
stdio and HTTP against `internal/testmcp/mcptestserver`, a test MCP server
with malicious and benign scenarios.

CI (`.github/workflows/ci.yml`) runs these checks on every push to main and on
pull requests; `release.yml` builds a release from a `v*` tag.

## License

[AGPL-3.0](LICENSE). Security reports: see [SECURITY.md](SECURITY.md). To contribute, see
[CONTRIBUTING.md](CONTRIBUTING.md).
