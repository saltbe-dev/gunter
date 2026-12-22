# vulnapp: a deliberately vulnerable test app

**Do not deploy.** Gunter's tests build and run this app on localhost to
check that the static audit, the dynamic tests and the fix flow find (and
re-test) real problems. It uses only the Go standard library and a tiny
in-memory SQL engine (`db.go`), so it runs without network or database.

Planted problems:

| Problem | Where |
|---|---|
| SQL injection (error-based and boolean) | `GET /api/products?name=` |
| IDOR | `GET /api/orders/{id}` returns any user's order |
| Session cookie without HttpOnly, Secure, SameSite | `POST /login` |
| Open CORS (origin reflected, with credentials) | every response |
| No brute-force protection, weak passwords | `POST /login` |
| CSRF: state change by cookie only | `POST /api/profile` |
| SSRF: fetches any URL | `GET /api/fetch?url=` |
| Missing security headers | every response |
| Dependency with known CVE | `web/package-lock.json` (lodash 4.17.15) |
| Detailed SQL errors returned to the client | `GET /api/products` |
