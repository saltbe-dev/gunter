# Cloud connector (optional)

Off by default. Everything else in Gunter works the same without it; the
free version is not made worse by the paid one. With a Saltbe account key
it does three things:

1. **Real-time Gunter Intel.** The cloud tells Gunter the URL of the
   real-time list. Gunter fetches it with the key (sent only to the cloud's
   own host) and verifies it exactly like the free list: signature by a
   locally trusted key, no downgrade, last good copy kept offline.
2. **Audit schedules.** The cloud keeps schedules (weekly, on every push).
   Gunter fetches them and hands each due run to Brine as a
   `scheduled_audit` request; Brine runs it **on the user's machine,
   through the user's CLI** (`POST /v1/audit`, and for `review`/`full` the
   guided review session). Only projects Gunter already knows, inside
   `project_roots`, are run; each run is handed over once.
3. **History.** Gunter uploads **only findings and metrics**: opaque project
   ids, scan dates, grades and counts, and per finding its id, rule,
   checklist item, fixed title, severity, source, status, dates and (for
   dependencies) package, version and advisory. **Never** code, evidence,
   what/why/fix texts, file names, lines, URLs, project names or paths,
   secrets (not even masked or hashed), tokens or the user's name. Titles
   written by a review session are replaced by "Review finding GA-xx".
   Right before sending, the payload is scanned for anything secret-like
   and refused if found. `gunter cloud payload` (or `GET /v1/cloud/payload`)
   shows exactly what would be sent.

## Setup

`bridge.json`:

```json
"cloud": { "enabled": true, "url": "https://…saltbe…/gunter/v1", "every": "15m" }
```

The URL is the one Saltbe publishes for the service (not live yet). The
key comes from the Saltbe sign-in, like Chip: Brine signs the user in and
calls `POST /v1/cloud/key {"key"}`; standalone, `gunter cloud login` reads
it from stdin, or set `GUNTER_CLOUD_KEY`. It is stored in
`$GUNTER_HOME/cloud/key` (0600). `gunter cloud logout` /
`DELETE /v1/cloud/key` removes it.

## Cloud API (what Gunter calls)

All with `Authorization: Bearer KEY`, https only, no redirects:

| | |
|---|---|
| `GET /config` | `{"intel_url": "…"}` |
| `GET /schedules` | `[{"id","project_id","kind":"static"\|"review"\|"full","reason":"weekly"\|"push","due"}]` |
| `POST /history` | the `gunter-cloud/1` document above |

## Admin API (Brine)

`GET /v1/cloud` (enabled, url, key set, last sync, last upload, last
error), `POST /v1/cloud/key`, `DELETE /v1/cloud/key`,
`GET /v1/cloud/payload`, `POST /v1/cloud/sync` (now; it also runs every
`every`). Request kind `scheduled_audit`: `{schedule, project_id, path,
kind, reason, due}`; answer ok when done.

## Proof

`e2e/cloud_test.go` runs the connector against a fake local cloud on the
vulnerable test app and fails if any line of the project's code, any
finding evidence or text, the project path, a secret reference or a
Gunter token appears in the upload, or if anything secret-like does.

The scheduler, history, panel, alerts and real-time channel delivery are
Saltbe's private service, not in this repository.
