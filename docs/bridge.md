# The Brine bridge (Phase 1.5)

Gunter is its own app. Brine runs it **in a container of its own** and talks
to it over one listener. The bridge in Brine stays thin: Brine installs a
checked release, starts the container, routes session MCP servers through
it, shows a Gunter tab and forwards Gunter's approvals to its own approvals
(`orch.Gate`). Gunter never gets the container runtime: when it needs
something only Brine can do, it **asks** (the request queue below).

This repository holds the Gunter side and a Go package for Brine:
`github.com/saltbe-dev/gunter/bridge`. The changes inside Brine itself live
in `saltbe-dev/brine` and are not part of this repository.

## `gunter serve`

```
 session (Claude Code, Codex, …) ──MCP token──>  http://gunter:8930/mcp/NAME ──> MCP server NAME
 Brine ───────────────────────────admin token──>  http://gunter:8930/v1/...
```

`$GUNTER_HOME/bridge.json` (must not be writable by group or others):

```json
{
  "listen": "0.0.0.0:8930",
  "allowed_hosts": ["gunter"],
  "servers": {
    "github": { "upstream": "https://api.githubcopilot.com/mcp/", "upstream_bearer_env": "GITHUB_TOKEN" },
    "files":  { "command": ["mcp-server-filesystem", "/data"] }
  }
}
```

- Each server has exactly one of `upstream` (streamable HTTP) or `command`
  (stdio). Stdio servers run **inside Gunter's container**, one process per
  MCP session, each with its own engine.
- Upstream credentials come from environment variables, never from the file.
- `listen` defaults to `127.0.0.1:8930`. A non-loopback address is only
  accepted with `allowed_hosts`: the names clients use (the container name on
  Brine's private network). Every request must carry one of those names or a
  loopback name in `Host` (and in `Origin`, if present) with the right port.
  Do not publish the port outside Brine's private network.
- Two tokens, both 32 random bytes, created on first use:
  - `http-token`: for sessions, opens `/mcp/NAME` only;
  - `admin-token`: for Brine, opens `/v1/` only. Sessions must never get
    it: with it an agent could approve its own calls.
  `GUNTER_HTTP_TOKEN` and `GUNTER_ADMIN_TOKEN` override the files. They must
  differ.
- The policy, pins, kill switches and log are the ones of Phase 1, in
  `$GUNTER_HOME` (a private volume of Gunter's container).

## Admin API (`/v1`)

All answers are JSON. Every string that comes from an MCP server or a
session (tool names, arguments, definitions) is untrusted: show it as plain
text.

| Method and path | What it does |
|---|---|
| `GET /v1/health` | `{ok, version, killed, policy_error}` |
| `GET /v1/status` | health, servers (endpoint, transport, pinned/changed/held/rejected, killed), kill switches, pending counts |
| `GET /v1/approvals?wait=25s` | pending approvals (long poll, at most 60 s) |
| `POST /v1/approvals/ID` | `{approved, by}`: answers that call only |
| `GET /v1/tools[?server=NAME]` | tool definitions with status, hash and findings |
| `POST /v1/tools/SERVER/TOOL/approve` or `/reject` | `{hash, by}`: the hash the user reviewed; a definition that changed meanwhile is not approved |
| `POST /v1/kill`, `POST /v1/unkill` | `{server?, reason?}`: global or per server |
| `GET /v1/log?n=50` | last log entries (metadata only) |
| `GET /v1/requests?wait=25s` | what Gunter asks Brine to do |
| `POST /v1/requests/ID` | `{ok, error?, result?}`: Brine's answer |
| `GET /v1/texts?lang=pt-BR` | UI texts of the Gunter tab |

Approvals still time out inside Gunter: no answer before the deadline means
deny, whether Brine is up or not.

## What Brine does with the `bridge` package

```go
c := &bridge.Client{BaseURL: "http://gunter:8930", AdminToken: adminToken}

// 1. install: check the release before using it
err := bridge.VerifyRelease(downloadedBinary, sha256sums, "gunter_linux_amd64")

// 2. approvals: Gunter's questions go to Brine's own approvals
go bridge.ForwardApprovals(ctx, c, myGate /* wraps orch.Gate */, userLang)

// 3. sessions: route each MCP server
srv, err := bridge.Route(ctx, mode, c, "http://gunter:8930", mcpToken, original)
// mode Off -> original, unchanged (Brine as today)
// mode On  -> Gunter's endpoint; if Gunter is down -> bridge.ErrDenied: do not start that MCP server

// 4. Gunter tab
st, _ := c.Status(ctx); texts := bridge.Texts(userLang) // en, pt-BR, es, fr
```

`Gate` is the only thing Brine implements: show a question, return the
answer, or an error on timeout. `Route` checks Gunter's health every time it
is called; Brine calls it when a session starts its MCP servers.

## Requests from Gunter to Brine

Gunter writes a request (`fix_session`, `fix_ready`, `fix_help`,
`memory`; see [fix.md](fix.md)); Brine polls
`GET /v1/requests`, does the work with its own runtime and answers. Nothing
connects into Brine and Gunter never holds container credentials.

## Releases

Once the release workflow is enabled (it lives in
[ci/release.yml.example](ci/release.yml.example); copy it to
`.github/workflows/release.yml` through the GitHub web interface, see
[ci/README.md](ci/README.md)), pushing a `v*` tag runs it: tests, static
binaries for linux and darwin (amd64, arm64) and `SHA256SUMS`. The
`Dockerfile` builds the container image (Alpine with git, non-root, no container runtime). The full contract for Brine is [brine-contract.md](brine-contract.md).
Stdio servers that need node or python need an image derived from one that
has them.

Brine should pin the expected checksums (or fetch `SHA256SUMS` only over
HTTPS from the release page): a checksum downloaded from the same place as a
tampered binary proves nothing.

## Not in this repository

The Brine side (`saltbe-dev/brine`, public, never pushed without the user's
OK): the on/off setting, pulling and starting the container on a private
network, the Gunter tab UI, the `Gate` over `orch.Gate`, calling `Route` when
sessions start and the pt-BR/es/fr strings in Brine's own i18n (the texts
here are ready to copy or to fetch from `/v1/texts`).
