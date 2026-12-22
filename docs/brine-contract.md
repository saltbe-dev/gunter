# Brine ↔ Gunter bridge contract (v1)

What Brine implements to run Gunter and talk to it. Self-contained: paste it
into a Brine session as is. Gunter is a separate app (Go, AGPL-3.0, repo
`saltbe-dev/gunter`), calls no LLM, runs in its own container and talks to
Brine over HTTP only. Gunter never gets the container runtime, the Docker
socket or any Brine credential: when it needs something only Brine can do,
it queues a **request** and Brine answers it.

## 1. Install and run

- **Image.** Not published yet: build from a tagged release of
  `saltbe-dev/gunter`: `docker build --build-arg VERSION=vX.Y.Z -t gunter:vX.Y.Z .`
  (Alpine + `git`, no Docker inside, non-root). Releases also ship static
  binaries and `SHA256SUMS`; check a binary with
  `bridge.VerifyRelease(binaryPath, sha256sums, "gunter_linux_amd64")`. Pin
  the expected checksums in Brine; a checksum downloaded from the same place
  as the binary proves nothing.
- **Command.** Default CMD `gunter serve` (optional `--config FILE`, default
  `$GUNTER_HOME/bridge.json`).
- **Port.** `8930/tcp`, on Brine's private network only; never publish it on
  the host. Session containers and Brine reach it as `http://gunter:8930`
  (`gunter` = the container name).
- **Volumes.**
  - `$GUNTER_HOME` = `/home/gunter/.gunter` on a **private named volume**
    (policy, pins, tokens, log, approvals, requests, findings, Intel copy).
    Nothing else mounts it, sessions above all. It must be owned by the uid
    the container runs as (create it once with e.g.
    `docker run --rm -u 0 -v gunter-home:/h alpine chown UID:GID /h`).
  - Project code: each project root mounted at the **same absolute path** it
    has in the session containers (e.g. `/workspace/PROJECT`) and listed in
    `project_roots`. Read-only is enough for audits (Gunter then cannot write
    `PROJECT/.gunter/report.md`; the report comes back over the API with a
    note). The fix flow (section 9) needs read-write: Gunter writes
    `PROJECT/.gunter/` (git-ignored by its own `.gitignore` with `*`) and
    creates git worktrees and branches `gunter/fix-*`. Gunter runs git with
    hooks and fsmonitor disabled, so project hooks never run in its
    container.
- **User.** Run with `--user UID:GID` of the owner of the project files.
- **Environment.**
  - `GUNTER_HOME`: set in the image.
  - `GUNTER_ADMIN_TOKEN`, `GUNTER_HTTP_TOKEN`: optional, ≥ 32 characters,
    must differ. Without them Gunter creates `$GUNTER_HOME/admin-token` and
    `$GUNTER_HOME/http-token` (32 random bytes, hex) on first start. Best:
    Brine generates both and passes them as env.
  - The upstream credentials named in `bridge.json` (`upstream_bearer_env`,
    `upstream_headers`), never in the file.
  - Passwords of dynamic-test accounts, under the env names the plan uses.
- **Network egress.** To the guarded HTTP MCP servers, to the Intel URL
  (GitHub releases; `"intel_url": "off"` disables) and to session
  containers for dynamic tests. Limit memory and CPU.
- **`$GUNTER_HOME/bridge.json`** (mode 0600, unknown fields rejected):

```json
{
  "listen": "0.0.0.0:8930",
  "allowed_hosts": ["gunter"],
  "servers": {
    "github": { "upstream": "https://api.githubcopilot.com/mcp/", "upstream_bearer_env": "GITHUB_TOKEN" },
    "files":  { "command": ["mcp-server-filesystem", "/data"] }
  },
  "project_roots": ["/workspace"],
  "intel_url": "",
  "intel_every": "6h"
}
```

  - Each server has exactly one of `upstream` (streamable HTTP, http(s) URL
    without credentials) or `command` (stdio, run inside Gunter's container,
    one process per MCP session, at most 16 sessions, 30 min idle).
    `upstream_headers`: `{"Header-Name": "ENV_VAR"}`. Server names:
    `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. Stdio servers needing node or python
    need an image derived from Gunter's.
  - `listen` defaults to `127.0.0.1:8930`; a non-loopback listen requires
    `allowed_hosts`.
  - `intel_url` empty = the default free channel; `"off"` = no updates.
  - `project_roots` empty = every project route answers 403.
- **Policy.** `$GUNTER_HOME/policy.json` (optional; `gunter init` writes an
  example). Defaults: unknown tools need approval, approvals time out after
  120 s and then deny.
- **Health.** `GET /v1/health` with the admin token.

## 2. Transport rules

- `Host` must be one of `allowed_hosts` or a loopback name, with port 8930;
  `Origin`, if present, too. Else **403** `{"error":"bad Host or Origin"}`.
- `/mcp/...` needs `Authorization: Bearer <http-token>`; `/v1/...` needs
  `Authorization: Bearer <admin-token>`. Wrong or missing: **401** with
  `WWW-Authenticate`. Each token opens only its half.
- **Sessions get only the http-token. The admin token never goes into a
  session container, env, file or prompt**: with it an agent could approve
  its own calls.
- Errors are JSON `{"error":"message"}`: 400 bad body or parameter, 401
  token, 403 Host/Origin or path outside `project_roots`, 404 unknown id or
  route, 409 conflict (definition changed, already exists), 422 re-test
  could not run, 500 internal.
- Every string that comes from an MCP server, a session or a project (tool
  names, arguments, definitions, evidence) is **untrusted**: render it as
  plain text, never as HTML or Markdown with live links.

## 3. MCP endpoints (sessions)

`http://gunter:8930/mcp/NAME`, streamable HTTP (MCP 2025-06-18), header
`Authorization: Bearer <http-token>`. Unknown NAME: 404 (JSON-RPC error
body). Stdio-backed endpoints use `Mcp-Session-Id`. Brine configures each
session MCP server with this URL and header instead of the original; NAME
must exist in `bridge.json`, so Brine writes the sessions' MCP servers there
(and restarts Gunter when the list changes).

## 4. On/off rule

- **Off:** Brine as without Gunter. MCP servers unchanged, nothing goes to
  Gunter.
- **On, Gunter healthy:** every session MCP server goes through
  `http://gunter:8930/mcp/NAME`.
- **On, Gunter down** (health fails or `ok:false`): that MCP server is
  **denied**: not started, never a fallback to the direct connection. Tell
  the user "Gunter is on but not reachable".

```go
srv, err := bridge.Route(ctx, mode, client, "http://gunter:8930", httpToken, original)
// bridge.Off -> original; bridge.On -> Gunter URL + header, or errors.Is(err, bridge.ErrDenied)
```

`Route` checks health on every call; call it whenever a session starts its
MCP servers.

## 5. Admin API: core

Base `http://gunter:8930`, header `Authorization: Bearer <admin-token>`,
JSON in and out, times RFC 3339 UTC.

| Method, path | Request | Response |
|---|---|---|
| GET `/v1/health` | – | `{"ok":true,"version":"v1.0.0","killed":false,"policy_error":"","intel_version":0,"intel_error":""}`; `policy_error` set = every call denied |
| GET `/v1/status` | – | health fields + `"servers":[{"name","endpoint":"/mcp/NAME","transport":"http"\|"stdio","pinned","changed","held","rejected","killed"}]`, `"kill_switches":[{"scope":"_global"\|NAME,"reason","since"}]`, `"pending_approvals"`, `"pending_requests"` |
| GET `/v1/approvals?wait=25s` | long poll, ≤ 60 s | `[{"id","kind","server","tool","args_preview","reason","created","expires"}]`; `kind`: `call`, an MCP method (`elicitation/create`, `sampling/createMessage`, …) or `dynamic-write` |
| POST `/v1/approvals/{id}` | `{"approved":true,"by":"user"}` | `{"ok":true}`; 404 unknown, expired or answered |
| GET `/v1/tools[?server=NAME]` | – | `[{"server","name","status":"pinned"\|"changed"\|"quarantined"\|"rejected","hash","pinned_hash","findings":[{"rule","severity","where","detail"}],"definition":{…untrusted…}}]` |
| POST `/v1/tools/{server}/{tool}/approve` \| `/reject` | `{"hash":"sha256:…","by":"…"}` (the hash the user saw) | `{"ok":true}`; 409 if the definition changed meanwhile |
| POST `/v1/kill`, `/v1/unkill` | `{"server":"NAME","reason":"…"}`; no server = global | `{"ok":true}`; applies at once |
| GET `/v1/log?n=50` | – | `[{"time","server","event","method","tool","decision","reason","rules"}]` (metadata only) |
| GET `/v1/requests?wait=25s` | long poll, ≤ 60 s | `[{"id":"16 hex","kind","payload":{…},"created"}]`, unanswered only |
| POST `/v1/requests/{id}` | `{"ok":true,"error":"","result":{…}}` | `{"ok":true}`; 404 unknown or answered |
| GET `/v1/texts?lang=pt-BR` | `en`, `pt-BR`, `es`, `fr` | `{"key":"text",…}` for the Gunter tab |

## 6. Approval queue

A call that needs approval is held inside Gunter and listed by
`GET /v1/approvals`. Brine shows it in **its own approvals UI** (localised
title and body, `args_preview` as untrusted plain text, countdown to
`expires`) and posts the answer to `POST /v1/approvals/{id}`. One approval
covers exactly that call, once. No answer before `expires` = Gunter denies
on its own, whether Brine is up or not.

```go
go bridge.ForwardApprovals(ctx, client, gate, lang)
// Brine implements bridge.Gate on top of orch.Gate:
//   Ask(ctx, bridge.Question{ID, Title, Body, Untrusted, Deadline}) (approved bool, by string, err error)
// error or ctx done = no answer.
```

Tool reviews (status `quarantined` or `changed`) live in the Gunter tab:
show the definition as plain text and its findings; approve or reject with
the shown `hash`.

## 7. Requests queue (Gunter → Brine)

Brine long-polls `GET /v1/requests?wait=25s` in a loop (on error, retry
after 2 s) and answers each request **once** with `POST /v1/requests/{id}`:
`{"ok":true,...}` or `{"ok":false,"error":"why"}`. Answered requests leave
the list. Unknown kinds: answer `{"ok":false,"error":"unsupported"}`.

| kind | payload | Brine does | result |
|---|---|---|---|
| `fix_session` | FixSession (§9) | open (attempt 1) or continue (attempt > 1) a fix session | `{"session":"id"}`, optional |
| `fix_ready` | FixReady (§9) | show diff + PR text, wait for the user | – (answer ok once shown) |
| `fix_help` | FixHelp (§9) | tell the user a person must look | – |
| `memory` | MemoryNote (§10) | store the lesson in the project memory | – |

## 8. Admin API: projects

`?path=` is an absolute path inside `project_roots` (as Gunter sees it),
else 403.

- `GET /v1/knowledge` → `["audit-checklist","audit-review","vendor-due-diligence"]`;
  `GET /v1/knowledge/{name}` → Markdown.
- `POST /v1/audit?path=P` → report `{grade, counts, findings:[{id, checklist,
  rule, title, severity, source, file, line, target, what, why, evidence,
  fix, needs_review, …}], fixed_now, coverage, notes, tools}`; opens fix jobs
  when the project is in fix mode.
- `GET /v1/audit/prompt?path=P` → Markdown for a CLI session doing the
  guided review; the session writes `.gunter/review.json`;
  `POST /v1/audit/import?path=P` with that JSON → report.
  `GET /v1/audit/report?path=P` → report.
- `GET /v1/projects` → ids; `GET /v1/projects/{id}` → findings, history,
  lessons; `POST /v1/findings/{project}/{id}`
  `{"status":"fixed"|"false_positive"|"open","by","note"}`.
- `GET /v1/metrics[?path=P]` → panel `{open, fixed, false_positives,
  mean_time_to_fix_seconds, severity, dependencies, grades, firewall,
  coverage, out_of_scope}`.
- `POST /v1/dynamic[?path=P]` `{"plan":{gunter-dynamic/1},"containers":[{"name","addr"}]}`
  → `{result, report}`. Targets: localhost, the listed session containers
  (private IPs) or domains verified by DNS TXT `_gunter-verify.DOMAIN` or
  `/.well-known/gunter-verify.txt`. Write tests ask approval (§6, kind
  `dynamic-write`).
- Vendor due diligence: `GET /v1/vendors`, `POST /v1/vendors`
  `{"name","domain"}`, `GET /v1/vendors/{id}`, `GET /v1/vendors/{id}/prompt`
  (Markdown for a CLI session), `POST /v1/vendors/{id}/import` (body
  `gunter-vendor/1`) → `{warnings, summary}`, `GET /v1/vendors/{id}/report`.

## 9. Fix sessions

- **Mode** per project: `POST /v1/fix/mode?path=P` `{"mode":"find"|"fix"}`
  (default `find`). In `fix`, after an audit or dynamic run Gunter opens a
  job per open high/critical finding (≤ 3 active per project). By hand:
  `POST /v1/fix?path=P` `{"finding":"ID","plan":{…}}` (plan needed for
  dynamic findings).
- **Job** (`GET /v1/fix[?path=P]`, `GET /v1/fix/{id}`): `{id (12 hex),
  project_id, project, worktree, sub, branch:"gunter/fix-ID", base,
  finding, plan, status: fixing|ready|needs_human|approved|cancelled,
  max_attempts:3, attempts:[{n,time,note,passed,result,head,changed}],
  session, head, diff_path, pr_path, created, updated, by, notes}`.
- **Flow.**
  1. Gunter creates branch `gunter/fix-ID` from HEAD and a worktree at
     `PROJECT/.gunter/fix/ID/`, and queues `fix_session`: `{job, project,
     worktree, worktree_rel, branch, base, attempt, max_attempts,
     finding:{id, rule, checklist, title, severity, source, file, line,
     target, what, why, evidence, fix}, snippet (redacted), last_result,
     prompt (Markdown, complete instructions)}`.
  2. **Brine opens a CLI session** with cwd = `worktree` (same path in the
     session container) and initial prompt = `prompt`. The session may edit
     and commit **only** on that branch; no push, no merge. Answer
     `{"ok":true,"result":{"session":"…"}}`. For `attempt > 1` send `prompt`
     (it carries `last_result`) to the same session if alive, else a new one.
  3. When the session finishes, **Brine** calls `POST /v1/fix/{id}/done`
     `{"note":"what changed","target":"http://…","containers":[{"name","addr"}]}`
     (`target` only for dynamic findings: the fixed app running from the
     worktree in a session container). Response = the job: `ready` (passed,
     `fix_ready` queued), `fixing` (failed, a new `fix_session` with
     `attempt+1` queued) or `needs_human` (3 failures, `fix_help` queued).
     **422** = the re-test could not run (app unreachable, no OSV copy, …):
     no attempt used, fix the cause and call again. 400 if not `fixing`.
  4. `fix_ready`: `{job, project, branch, base, head, title, body (PR text,
     Markdown), diffstat}`; the redacted diff is `PROJECT/.gunter/fix/ID.diff`
     (or `git diff base..head`). Brine shows it and waits. **Nothing is
     merged or pushed without the user's explicit approval.** On approval
     Brine merges locally or pushes the branch and opens the PR (pushing
     to a public repo always needs the user's OK), then calls
     `POST /v1/fix/{id}/approve` `{"by":"user"}`: the finding closes in the
     metrics. On rejection: `POST /v1/fix/{id}/cancel` `{"by","note"}`
     (removes worktree and branch).
  5. `fix_help`: `{job, project, branch, finding, title, attempts:["attempt
     1: …"]}`: notify the user.
  6. Also `GET /v1/fix/{id}/prompt` (Markdown) and
     `POST /v1/fix/{id}/false-positive` `{"by","note"}`.
- Only Brine (admin token) calls done, approve and cancel; never a session.

## 10. Lessons → Chip

After a passed re-test Gunter adds a lesson to the project and queues
`memory`: `{"project":"/workspace/app","text":"Object loaded by id without
an owner check (GA-06 idor-lookup) appeared in main.go; fixed in 2
attempt(s): …","tags":["gunter","security","idor-lookup"]}` (already
redacted). Brine writes it to the project memory: with Chip on, a Chip note
(the store the sessions' `memory_write` uses), scoped to the project, with
the tags; with Chip off, Brine's own project notes or nothing. Then answer
`{"ok":true}` (or `ok:false` with the error). Gunter keeps the lessons too
(later fix prompts, `GET /v1/audit/prompt`), so Chip is optional.

## 11. Go package

`import "github.com/saltbe-dev/gunter/bridge"` (no dependencies): client
`&bridge.Client{BaseURL:"http://gunter:8930", AdminToken: tok}` with a method
per route above (`Health`, `Status`, `Approvals`, `Decide`, `Tools`,
`ReviewTool`, `Kill`, `Unkill`, `Log`, `Requests`, `Answer`, `Texts`,
`Knowledge`, `Audit`, `AuditPrompt`, `AuditImport`, `Vendor*`, `Fix*`), the
wire types (`FixSession`, `FixReady`, `FixHelp`, `MemoryNote`, …), `Route`,
`ForwardApprovals`, `Gate`, `VerifyRelease`, `Texts`. Errors:
`*bridge.APIError{Status, Message}` or `bridge.ErrUnavailable`.

## 12. Brine checklist

1. Setting: Gunter off (default) / on.
2. Pinned, checksum-verified release; container on the private network,
   private `$GUNTER_HOME` volume, project roots at the sessions' paths,
   `--user` of the project owner, both tokens via env.
3. `bridge.json` from the sessions' MCP servers.
4. `bridge.Route` for session MCP servers; never the admin token in a session.
5. `ForwardApprovals` to `orch.Gate`.
6. Gunter tab: status, tool reviews, kill switch, log, metrics, audits,
   vendors, fix jobs; texts en / pt-BR / es / fr.
7. Requests loop (`fix_session`, `fix_ready`, `fix_help`, `memory`, and the
   kinds below).
8. Ask the user before any push or merge.

## 13. Pentest plugins (Phase 6.6)

Off by default: `"pentest": {"enabled": true, "nuclei_image":
"projectdiscovery/nuclei@sha256:…", "nuclei_templates": "VOLUME",
"timeout_seconds": 900}` in `bridge.json`. Brine keeps a named volume with
the nuclei templates, updated **outside** scoped runs.

- `GET /v1/pentest/plugins` → `[{"name":"nuclei","license":"MIT","enabled"}]`.
- `POST /v1/pentest[?path=P]` `{"plugin":"nuclei","target":"http://app:8080/",
  "env":"local"|"staging","rate":5,"containers":[{"name","addr"}]}` →
  `{"result":{plugin, target, authorization, findings, dropped_out_of_scope,
  exit_code, spec},"report":{…},"fix_jobs":[…]}`. It **blocks** until Brine
  answers the `pentest_run` request below: run the requests loop on its
  own goroutine and give this call a long HTTP timeout. 403: plugins off,
  or target not authorized (localhost, unverified domain, production);
  502: Brine could not run it.
- Request `pentest_run`, payload `PentestSpec`: `{plugin, image, args[],
  mounts:[{source (named volume), target, read_only}], tmpfs[], env{},
  egress:[{host, ip, port}], user, read_only_rootfs, cap_drop:["ALL"],
  no_new_privileges, memory_mb, cpus, pids, timeout_seconds,
  max_output_bytes}`. Brine runs exactly that image with exactly those
  arguments and limits, on a network where the container can reach **only**
  the `egress` IP:port pairs (e.g. an internal network holding just the
  target container, or a firewall rule); never the host network, never the
  Docker socket. Kill it after `timeout_seconds`. Answer
  `{"ok":true,"result":{"exit_code":0,"stdout":"…JSONL…","stderr":"…"}}`
  (stdout ≤ `max_output_bytes`), or `ok:false` with the error.
- Pentest findings enter the fix flow (§9). Their re-test queues another
  `pentest_run` limited to one template; pass `target` and `containers` in
  `POST /v1/fix/ID/done` (`bridge.FixDoneRequest`).
- Strix is not offered: it needs the host's container runtime.

## 14. Cloud connector (Phase 7, optional)

Off by default: `"cloud": {"enabled": true, "url": "…", "every": "15m"}`
in `bridge.json`. Brine signs the user in to Saltbe (as for Chip) and
stores the account key with `POST /v1/cloud/key` `{"key":"…"}`
(`DELETE /v1/cloud/key` on sign-out). Never give that key to a session.

- `GET /v1/cloud` → `{enabled, url, key (bool), last_sync, last_upload,
  last_error, intel_url}`; `POST /v1/cloud/sync` → `{intel_updated,
  queued_schedules, skipped_schedules, uploaded}` (403 off, 400 no key,
  502 cloud error); `GET /v1/cloud/payload` → exactly what is uploaded
  (show it to the user on request).
- Request `scheduled_audit`, payload `{schedule, project_id, path,
  kind: static|review|full, reason: weekly|push, due}`: run it on the
  user's machine through the user's CLI: `POST /v1/audit?path=…`, and for
  `review`/`full` also open a CLI session with `GET /v1/audit/prompt` and
  import its review. Answer `{"ok":true}` when done (or `ok:false`).
- Only findings and metrics leave (see docs/cloud.md); never code,
  evidence, paths, secrets or tokens.
