# Security audit of the user's app (Phase 3: knowledge packs and static audit)

Gunter reviews the project open in a Brine session. Deterministic work
(rules, scanners, counting) is done by Gunter; work that needs judgment is
done by the user's own CLI session, guided by Gunter's knowledge packs.
Gunter never calls a language model.

## Knowledge packs

Versioned Markdown in [`knowledge/`](../knowledge), compiled into the binary:

- `audit-checklist`: the 18-item web/SaaS checklist (GA-01 … GA-18). Each
  item says whether it is checked by **code** review, **dynamic** test or
  **both**; GA-09 is marked as reliability, not a vulnerability.
- `audit-review`: how the CLI session does the guided review and the
  `gunter-review/1` format it writes.

`gunter knowledge show NAME` prints a pack; Brine gets them from
`GET /v1/knowledge/NAME` and loads them into the session.

## Flow

```sh
gunter audit run [DIR]          # 1. static scanners; writes DIR/.gunter/report.{md,json}
gunter audit prompt [DIR]       # 2. what the CLI session gets: packs + scanner leads
#                                  3. the session reviews and writes .gunter/review.json
gunter audit import --project DIR DIR/.gunter/review.json   # 4. merge it
gunter audit report [DIR]       # the report again, at any time
```

`DIR/.gunter/` holds a `.gitignore` with `*`: reports are never committed.

## Static scanners (built in)

| Scanner | Checks | Checklist |
|---|---|---|
| Regex rules (Go, JS/TS, Python, Ruby, PHP, Java) | SQL built from strings, CORS `*` or reflected origin, cookies set without `httpOnly` (JS), TLS checks off, debug mode, fast password hashes, `eval`, JWT `none`/no verify, HTML sinks, SSRF from request URLs, error details sent to clients, HTTP servers without timeouts (reliability) | GA-01/02/03/04/07/09/13/15/16/17/18 |
| Go AST | `http.Cookie` without `HttpOnly`/`Secure`/`SameSite`; handlers that load a record by an id from the request with a query that has no owner/user condition (IDOR, marked *needs review*) | GA-06, GA-17 |
| Secrets | the same patterns as the firewall's redaction; in code only quoted literals count | GA-15 |
| Dependencies | `go.mod`, `package-lock.json` (v1–v3), `package.json` (exact versions), `requirements*.txt` (`==`), checked against a **local OSV copy** and Gunter Intel | GA-12 |

Rules are heuristics: they find common shapes, miss others, and some hits
are not exploitable. That is what the guided review is for.

**Offline.** Scans never go online. `gunter osv update` downloads the OSV
archives (`npm`, `Go`, `PyPI` by default; data under CC BY 4.0) into
`$GUNTER_HOME/osv`; without them dependencies are listed in the notes as not
checked. `--osv DIR` adds a directory of OSV JSON files.

## External scanners (optional)

Run when installed and on `PATH` (`--no-external` turns them off). They are
run as separate programs, not embedded:

| Tool | License | Use |
|---|---|---|
| osv-scanner | Apache-2.0 | dependency CVEs with the online OSV database |
| gitleaks | MIT | secrets, run with `--redact`; Gunter never stores the value |

Both licences are compatible with AGPL-3.0. trivy (Apache-2.0) is a
candidate for container images; it is not integrated yet.

## Secrets

A secret is never stored or printed: findings keep its type, a masked form
(`ghp_****(40 chars)`) and an HMAC with the local key. Evidence lines are
redacted, and so is every text the CLI session imports.

## Report

- Grade A–F from open vulnerabilities (reliability items and `info` do not
  count): **F** any critical or 4+ high; **D** 2–3 high; **C** 1 high or 6+
  medium; **B** some medium; **A** only low or none.
- Findings by severity, each with what it is, why it matters (one
  sentence), evidence (file:line, masked) and how to fix it (code or
  config), and a stable id.
- Checklist coverage: per item, what checked it (static rules, code review,
  dynamic tests) or "not checked". Nothing is reported as fine without
  having been checked.

## Tracking

Each project (keyed by its absolute path) has a store in
`$GUNTER_HOME/projects/`. A finding is **open** when first seen; a later
scan of the same kind that does not see it closes it as **fixed** (with the
time and the git commit); if it comes back it is **reopened**. Static scans
close only static findings; review imports close only review findings.
`gunter findings mark ID false_positive|fixed|open` sets a status by hand,
and findings the review dismisses become false positives. Phase 5 builds the
metrics on this history.

## Through Brine

The admin API has `POST /v1/audit?path=`, `GET /v1/audit/prompt?path=`,
`POST /v1/audit/import?path=` and `GET /v1/audit/report?path=`. Brine
mounts the session's project read-only into Gunter's container under one of
`project_roots` (in `bridge.json`); other paths are refused, and audits are
refused when no root is configured.
