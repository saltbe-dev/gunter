# Find, fix, test again

Gunter is not a pentester. What it adds is the loop: it finds a problem,
asks Brine for a session that fixes it in a branch of its own, tests the
same problem again, and prepares the change for your approval. Gunter never
runs agents, never merges and never pushes.

## Modes

Per project:

```sh
gunter fix mode --project DIR find   # default: Gunter only finds
gunter fix mode --project DIR fix    # find + open fix sessions
```

In `fix` mode, after `gunter audit run` and `gunter dynamic run` (and the
same admin API calls) Gunter opens a job for each open **high or critical**
finding, at most 3 active jobs per project. Findings of the guided review
are not opened automatically (Gunter cannot re-test them). Dynamic findings
need the plan, which `dynamic run` passes along. In `find` mode, or for any
finding, you can start a job by hand:

```sh
gunter fix start --project DIR FINDING           # static finding
gunter fix start --project DIR --plan P.json ID  # dynamic finding
```

## A job, step by step

1. **Branch and worktree.** Gunter creates branch `gunter/fix-JOB` from the
   current commit and a worktree in `DIR/.gunter/fix/JOB/` (ignored by git
   and by the scanners). It scans the base commit once, to tell new
   findings from old ones later.
2. **Fix session.** Gunter queues a `fix_session` request for Brine with the
   finding, the evidence, the code around it (secrets redacted; none for
   secret findings), lessons from past fixes and the prompt. Brine opens a
   CLI session in the worktree. Without Brine, `gunter fix prompt JOB` prints
   the prompt for any CLI session.
3. **Re-test.** When the session is done, Brine calls
   `POST /v1/fix/JOB/done` (or you run `gunter fix done JOB --note "..."`).
   Gunter stages the worktree and checks:
   - the same finding is gone: same id, or the same rule in the same file
     (for dependencies: same package and advisory), so moving the code
     around does not pass;
   - for dynamic findings, the same category runs again against the fixed
     app (`--target URL`, still only localhost, session containers or
     verified domains) and the same rule on the same method and path is gone;
   - the change is not empty and adds no secret;
   - no new high or critical finding appeared.
4. **Passed.** Gunter commits what the session left uncommitted (on the fix
   branch only), writes a redacted diff to `.gunter/fix/JOB.diff` and the PR
   text to `.gunter/fix/JOB.pr.md`, and queues `fix_ready` for Brine. Brine
   shows it and waits for you.
5. **Failed.** The result goes back to the session (a new `fix_session`
   with `attempt` and `last_result`). After **3** failed re-tests the job
   becomes `needs_human` and Gunter queues `fix_help`.
6. **Approved.** Only after you approve, Brine calls
   `POST /v1/fix/JOB/approve` (or you run `gunter fix approve JOB`): the
   finding closes in the metrics (`fixed_by: fix-session`, with its time to
   fix). Brine, or you, merges or opens the PR. If the branch is not merged,
   the next scan of the main branch reopens the finding.
7. **Lesson.** A passed fix adds a lesson to the project ("IDOR (GA-06
   idor-lookup) appeared in main.go; fixed in 2 attempts: …"). It shows up
   in the next fix prompts and in `gunter audit prompt`, and Gunter queues a
   `memory` request so Brine keeps it in the project memory.

`gunter fix cancel JOB` removes the worktree and the branch.
`gunter fix false-positive JOB --note "..."` marks the finding as a false
positive and cancels the job.

## Admin API

| Route | |
|---|---|
| `POST /v1/fix/mode?path=P` `{"mode"}` | `find` or `fix` |
| `POST /v1/fix?path=P` `{"finding", "plan"?}` | start a job |
| `GET /v1/fix[?path=P]` | jobs |
| `GET /v1/fix/{id}`, `GET /v1/fix/{id}/prompt` | one job, its prompt |
| `POST /v1/fix/{id}/done` `{"note","target","containers"}` | re-test (422 if it could not run; no attempt used) |
| `POST /v1/fix/{id}/approve` `{"by"}` | the user approved |
| `POST /v1/fix/{id}/cancel`, `/false-positive` | |

Requests Gunter queues for Brine (`GET /v1/requests`): `fix_session`,
`fix_ready`, `fix_help`, `memory`. Payload types are in package `bridge`
(`FixSession`, `FixReady`, `FixHelp`, `MemoryNote`). Brine may answer
`fix_session` with `{"session": "ID"}`.

Paths must be inside `project_roots`. Sessions only hold the MCP token, so
an agent cannot approve its own fix through the admin API.

## Limits

- Re-tests are as good as the checks: a static rule that no longer matches
  is not proof the problem is gone. The PR text says how it was re-tested;
  a person still reviews the diff.
- Findings of the guided review cannot be re-tested by Gunter.
- Run standalone (without Brine), a session running as your user could run
  `gunter fix approve` itself. Inside Brine, approval needs the admin token.
- Dynamic re-tests need the fixed app running from the worktree; starting
  it is the session's (or Brine's) job.
