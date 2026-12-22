# Gunter knowledge pack: web/SaaS security checklist

Version: 1. Loaded into a Brine CLI session when the user asks for a
security audit. Each item says how it is checked:

- **code**: code review (Gunter's static scanners plus your review);
- **dynamic**: a test against a running target the user controls
  (`gunter dynamic`, only localhost, the session's containers or verified
  domains);
- **both**.

Rules for whoever runs this checklist:

- Never read, print, log or commit secrets. Refer to a secret by file and
  line, or by its masked form (`ghp_****`).
- Dynamic tests only against authorized targets. Production is read-only
  unless the user approves a write test in the UI.
- Every finding needs evidence (file:line or request/response) and a
  concrete fix (code or config).
- Do not claim something is safe without checking it; say "not checked".

## GA-01 General: sensitive information and dev vs production (both)
- Secrets, internal hostnames, stack traces or debug pages reachable in
  production; debug flags on (`DEBUG=True`, `app.run(debug=True)`,
  `NODE_ENV` not `production`).
- Public search exposure: Gunter **suggests** queries, it does not run a
  search engine. Suggest to the user, for their own domain:
  `site:DOMAIN ext:env OR ext:log OR ext:sql`, `site:DOMAIN inurl:admin`,
  `site:DOMAIN "index of /"`, `"DOMAIN" password OR api_key site:github.com`.
- Fix: separate configuration per environment, debug off in production,
  generic error pages.

## GA-02 Frontend: input validation, XSS, information leaks in the UI (both)
- Client-side validation is for usability only; never trust it.
- XSS: `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `document.write`,
  templates with escaping disabled (`|safe`, `template.HTML(userInput)`).
- Fix: render as text, use the framework's escaping, add a strict
  Content-Security-Policy.

## GA-03 Backend: server-side validation, business logic, authorization (code)
- Every input validated on the server (type, length, range, allowed values).
- Every handler checks authentication **and** authorization for the object
  it touches. Look for handlers that read an id and never use the current
  user.
- Business rules enforced on the server (prices, quantities, state
  transitions, limits).

## GA-04 SQL injection (both)
- Any query built by concatenation, `fmt.Sprintf`, f-strings, `%`,
  `.format`, template literals, including stored procedures that build
  dynamic SQL. UNION-based and blind (boolean/time) variants.
- Fix: parameterised queries (`db.Query("... WHERE name = ?", name)`,
  `$1`, named parameters), an allow-list for identifiers (column names,
  sort order).

## GA-05 Weak authentication (both)
- Weak or default passwords accepted, no lockout after failed attempts,
  sessions that never expire, password reset with guessable or reusable
  tokens, no 2FA option for sensitive accounts.
- Fix: minimum length and breached-password check, lockout or backoff,
  idle and absolute session timeouts, single-use expiring reset tokens, 2FA.

## GA-06 IDOR (insecure direct object references) (both)
- Objects fetched by an id from the URL or body without checking that the
  current user may see them; sequential or guessable ids; endpoints that
  work without authentication.
- Fix: load objects scoped to the user (`WHERE id = ? AND owner_id = ?`),
  return 404 for objects of others, random ids are defence in depth only.

## GA-07 Passwords in the database (code)
- Plain text, reversible encryption, fast hashes (MD5, SHA-1, SHA-256)
  without a work factor or salt.
- Fix: bcrypt, scrypt or Argon2id with a per-password salt.

## GA-08 Brute force (dynamic)
- Login, reset, OTP and signup without rate limiting, CAPTCHA after
  failures, temporary lockout or monitoring of patterns.
- Fix: limits per account and per IP, exponential backoff, alerts.

## GA-09 Long operations and uploads (both) — reliability, not a vulnerability
- No timeouts on requests, uploads or outbound calls; errors not handled;
  memory that grows with input size.
- Fix: server and client timeouts, streaming, size limits, background jobs.

## GA-10 CSRF (both)
- State-changing requests authenticated by cookies without a CSRF token,
  `SameSite` or an Origin/Referer check.
- Fix: CSRF tokens, `SameSite=Lax` or `Strict`, check `Origin`.

## GA-11 File upload without validation (both)
- Type checked only by extension or client MIME, no size limit, files
  served from the web root, original names used (path traversal `../`).
- Fix: check content type by magic bytes, size limit, random names, store
  outside the web root, serve with `Content-Disposition: attachment`.

## GA-12 Vulnerable dependencies (code)
- Libraries with known CVEs, outdated versions, no update process.
- Fix: upgrade to the fixed version Gunter reports, keep a lockfile,
  automate updates.

## GA-13 Tokens (both)
- Tokens without expiry, refresh tokens that never rotate, tokens in
  `localStorage`, no revocation on logout or password change, JWT `none`
  algorithm or no signature check.
- Fix: short-lived access tokens, rotating refresh tokens in HttpOnly
  cookies, a revocation list, pin the JWT algorithm.

## GA-14 Rate limiting (dynamic)
- No limits per endpoint or per user, no way to tell users from bots,
  expensive endpoints open to abuse.
- Fix: limits per user, IP and endpoint; quotas; `429` with `Retry-After`.

## GA-15 Sensitive information exposed (both)
- Secrets or personal data in logs, detailed error messages, comments,
  environment variables shown in debug pages, source maps in production.
- Fix: structured logs with redaction, generic errors, remove secrets from
  code and rotate them.

## GA-16 SSRF (both)
- The server fetches URLs that users control (webhooks, image fetchers,
  imports), follows redirects, can reach internal addresses
  (`169.254.169.254`, `localhost`, private ranges).
- Fix: allow-list of hosts, resolve and block private ranges, no redirects,
  a separate egress proxy.

## GA-17 Cookies (both)
- Session cookies without `HttpOnly`, `Secure`, `SameSite`; too broad
  `Domain`/`Path`; long expiry; session id not rotated at login.
- Fix: `HttpOnly; Secure; SameSite=Lax` (or `Strict`), narrow scope, rotate
  the session id at login.

## GA-18 CORS (both)
- `Access-Control-Allow-Origin: *` on authenticated endpoints, the request
  `Origin` reflected back, `Allow-Credentials: true` with a broad origin,
  `null` origin allowed.
- Fix: an explicit allow-list of origins, credentials only for those.
