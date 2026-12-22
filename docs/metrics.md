# Security metrics (Phase 5)

Computed automatically from what Gunter sees inside Brine: the findings of
each project (static audit, guided review, dynamic tests) and the
firewall's log. Nothing leaves the machine.

```sh
gunter metrics                  # all projects
gunter metrics --project DIR    # one project
gunter metrics --json           # what the Gunter tab in Brine shows (also GET /v1/metrics)
```

| Metric | How it is measured |
|---|---|
| Vulnerabilities per severity | open findings; "new this month" = first seen since the 1st of the month (UTC) |
| Unfixed rate per severity | open / (open + fixed); false positives are left out |
| Mean time to fix | from first seen to the scan (or the fix flow) that closed it, overall and per severity |
| Dependencies with CVE | open `vulnerable-dependency` and `intel-package` findings, with the fixed version and days open |
| Grade over time | the grade after every scan, review and dynamic run |
| Firewall | calls, allowed, allowed after approval, blocked (with reasons), approvals denied or timed out, results marked or blocked, tools suspended (definition changed), tools held, Gunter Intel blocks, false positives |
| Coverage | projects audited (and in the last 30 days, and with dynamic tests), MCP servers guarded |

## Tracking (open → fixed)

See [audit.md](audit.md#tracking): a finding is closed when a scan of the
same kind no longer sees it, with the time and git commit; it is reopened if
it comes back. Brine can set a status by hand with
`POST /v1/findings/PROJECT/ID` (`false_positive`, `fixed`, `open`), the CLI
with `gunter findings mark`. History is in `GET /v1/projects/ID`.

## False positives

- Findings: marked by the user or dismissed in the guided review.
- Firewall: a tool the rules held that a person approves counts as a false
  positive automatically; `gunter false-positive --server S --tool T`
  records a wrong block or mark of a result.

## Out of scope

Organisation metrics that need data from outside Brine are not measured:
staff 2FA adoption, phishing, training, ISO/SOC 2 compliance, cost per
incident, reputation.
