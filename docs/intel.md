# Gunter Intel (Phase 2)

Gunter Intel is a signed list of known-malicious MCP servers, packages, tool
definitions and patterns. The data is open (CC BY 4.0) and lives in its own
public repository, `saltbe-dev/gunter-intel`. The template of that repository
is in [`intel/template/`](../intel/template/README.md) (format, JSON schema,
contribution rules, release workflow).

## What Gunter does with it

- **On connect.** When a server is started or answers `initialize`, Gunter
  compares its identity with the list: `serverInfo.name` (and
  `name@version`), the command line (also packages run with `npx`/`uvx`,
  with or without a version) and the host of its URL. A critical or high
  match blocks the session: `initialize` and every later request get an
  error naming the entry. Logged as `"event":"intel"`.
- **On tools/list** (a tool is installed or updated). Each definition's
  hash is compared with `tool_hash` entries and its texts with `pattern`
  entries. A critical or high match hides the tool and denies calls to it,
  even if it was pinned before the list knew about it. Medium and low
  matches are added as findings (`intel-listed`).
- **`gunter intel check`** answers the same question by hand, for a server
  name, URL, command or package.

## Updates and offline use

```sh
gunter intel trust saltbe-intel.pub   # once: the publisher key
gunter intel update                   # download, verify, install
gunter intel status
```

- `update` downloads the list and `LIST.minisig` (HTTPS only, at most
  16 MiB, redirects only to HTTPS). `gunter serve` updates at start and
  every 6 hours (`intel_url`, `intel_every` in `bridge.json`; `"off"`
  disables it). `GUNTER_INTEL_URL` changes the default URL.
- The signature is checked **before** anything is parsed or used. Then:
  - an older `version` than the installed one is refused (rollback);
  - a different list with the same `version` is refused;
  - unknown fields, types or bad entries reject the whole list.
- The local copy (`$GUNTER_HOME/intel/current.json`, list and signature in
  one file, replaced atomically) is **verified again every time it is
  loaded**. A copy changed on disk is rejected: it is not used, an alert is
  printed, and `gunter intel status` and `/v1/health` (`intel_error`) say so.
- Without internet, the last verified copy is used. With no copy at all,
  nothing is listed and the firewall works as in Phase 1.

## Signatures

minisign file format, Ed25519 over the whole file (`minisign -S -l`;
legacy, non-prehashed). Gunter does not accept the prehashed `ED` variant,
which needs BLAKE2b. Keys:

- Trusted keys are `intel.DefaultKeys` (compiled in) plus
  `$GUNTER_HOME/intel/trusted-keys.pub` (`gunter intel trust`).
- `gunter intel keygen --out PREFIX` writes `PREFIX.pub` (minisign format)
  and `PREFIX.key` (Gunter's own format, unencrypted: keep it offline).
- `gunter intel sign --key KEY LIST` writes `LIST.minisig`.

**Saltbe's publisher key does not exist yet.** Until it is created and its
public part is compiled in (`internal/intel/store.go`, `DefaultKeys`),
every user must run `gunter intel trust` with the key Saltbe publishes.

## Channels

`gunter intel free-channel --in full.json --out free.json` builds the free
channel: critical and actively exploited (`"exploited": true`) entries at
once, the rest 30 days after their `date`. The real-time channel is the full
list. Both use the same format and signature, so Gunter treats them alike.

## Threats to the list itself

| Attack | Defence |
|---|---|
| Tampered download or mirror | signature checked against keys already trusted |
| Old list replayed (to unlist a threat) | `version` must grow |
| Local copy edited | re-verified on every load; rejected copy not used |
| Publisher key stolen | rotate: ship a new key in a release, remove the old one |
| List made to block good servers | only Saltbe signs; entries need public evidence; review before release |
| List withheld (freeze) | `status` shows when the copy was generated and installed |
