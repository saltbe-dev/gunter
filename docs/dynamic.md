# Dynamic tests (Phase 4)

Gunter tests a running app with safe payloads, **only against targets the
user controls**. This is a legal requirement, enforced in code.

## Who may be tested

| Target | How Gunter knows | What runs |
|---|---|---|
| `localhost`, `127.0.0.0/8`, `::1` (by name or IP literal) | the URL itself | all tests |
| a session container | Brine declares `NAME=IP` (private IP only) | all tests |
| a verified domain | DNS TXT `_gunter-verify.DOMAIN` (covers subdomains) or `https://HOST/.well-known/gunter-verify.txt` (that host only) with Gunter's token | all tests |
| anything else | – | **passive only**: one plain `GET` of the URL; headers and cookies of that answer are checked |

- A domain that merely resolves to `127.0.0.1` is **not** localhost: DNS can
  say anything. Verified domains that resolve to loopback, link-local or
  unspecified addresses are refused.
- `gunter target verify DOMAIN` prints the token and both ways to publish it;
  `gunter target check URL` says what Gunter may do.
- The environment is `local`, `staging` or `production` (`env` in the plan).
  Localhost and containers default to `local`; any other target defaults to
  **production**.

## Safety rails (the guard)

Every request of a run goes through one client that:

- only talks to the target's scheme, host and port; paths in the plan must
  start with `/`;
- dials only the addresses resolved when the target was authorized (no DNS
  rebinding in the middle of a run), never through a proxy;
- follows no redirects;
- spaces requests (default 5 per second, at most 20) and halves the rate on
  `429`/`503`; stops after the budget (default 300 requests);
- identifies itself: `User-Agent: Gunter-dynamic-test (authorized target)`.

**Production is read-only.** Tests that write data or change state (`csrf`,
`brute-force`) never run on production, and on local or staging targets each
needs an explicit approval (the same approvals as tool calls: `gunter
approvals`/`approve` or Brine's UI). No answer before the timeout = skipped.

Test account passwords come from environment variables named in the plan
(`password_env`); they are never written to the plan, the logs or the report.

## Plan

```json
{
  "format": "gunter-dynamic/1",
  "target": "http://127.0.0.1:8080/",
  "env": "local",
  "auth": {
    "login": { "method": "POST", "path": "/login", "form": { "user": "{username}", "password": "{password}" } },
    "users": [ { "name": "alice", "username": "alice", "password_env": "TEST_PW_ALICE" },
               { "name": "bob",   "username": "bob",   "password_env": "TEST_PW_BOB" } ]
  },
  "endpoints": [ { "method": "GET", "path": "/api/products", "params": { "name": "apple" } } ],
  "objects":   [ { "path": "/api/orders/2", "owner": "bob" } ],
  "writes":    [ { "method": "POST", "path": "/api/profile", "form": { "email": "gunter-test@example.invalid" } } ],
  "ssrf":      [ { "method": "GET", "path": "/api/fetch", "param": "url" } ],
  "brute_force": { "user": "alice", "attempts": 15 },
  "rate": 5,
  "budget": 300
}
```

```sh
gunter dynamic run --project . plan.json
```

## Categories

| Category | Checklist | Kind | What it does |
|---|---|---|---|
| `headers` | GA-01, GA-02 | passive | CSP, `nosniff`, frame protection, HSTS (HTTPS), Referrer-Policy on the first answer |
| `cookies` | GA-17 | passive | `HttpOnly`, `Secure`, `SameSite` on every cookie seen |
| `cors` | GA-18 | read | sends `Origin: https://gunter-cors-probe.invalid`; reflected or `*` origins |
| `sqli` | GA-04, GA-15 | read | per GET parameter: a lone quote (error-based) and `' OR '1'='1` vs `' AND '1'='2` (boolean); database errors in answers |
| `idor` | GA-06 | read | each object fetched by its owner, by the other test users and without a session |
| `ssrf` | GA-16 | read | the parameter gets the URL of a one-time canary Gunter listens on; only for localhost targets |
| `csrf` | GA-10 | **write** | state-changing requests with the session cookie, a foreign `Origin` and no token |
| `brute-force` | GA-08, GA-14 | **write** | N wrong passwords for one test user; no `429`/`423`/`Retry-After` = no protection |

Not covered dynamically yet: file uploads (GA-11), tokens (GA-13), weak
authentication beyond brute force (GA-05) and long operations (GA-09); they
stay with the static audit and the guided review.

Findings use the same model as the static audit (what, why, evidence, fix),
with `source: dynamic` and the request as target. With `--project` they are
tracked in that project: a later run of the same categories against the same
target closes the ones that are gone.

## Through Brine

`POST /v1/dynamic?path=PROJECT` with `{"plan": {...}, "containers": [{"name": "web", "addr": "172.18.0.3"}]}`.
Brine declares the session's containers; Gunter cannot list them itself
(it has no container runtime).
