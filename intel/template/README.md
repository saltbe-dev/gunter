# Gunter Intel

A public, signed list of known-malicious **MCP servers, packages, tool
definitions and patterns**, used by [Gunter](https://github.com/saltbe-dev/gunter)
to block them before they get in.

> This folder is the template of the `saltbe-dev/gunter-intel` repository.
> Copy it to the root of that repository.

## Files

- `lists/full.json`: every entry, maintained by pull request.
- Releases publish two signed lists built from it:
  - `free.json` (+ `free.json.minisig`): for everyone. Entries that are
    **critical or actively exploited go out at once**; the others appear
    30 days after their date.
  - `realtime.json` (+ `.minisig`): everything at once (Gunter Pro).

Both channels have the same format and the same signature scheme.

## Format (`gunter-intel/1`)

```json
{
  "format": "gunter-intel/1",
  "channel": "free",
  "version": 42,
  "generated": "2026-12-22T00:00:00Z",
  "license": "CC-BY-4.0",
  "entries": [
    {
      "id": "GI-2026-0001",
      "type": "mcp_server",
      "indicator": "name-of-the-server",
      "severity": "critical",
      "description": "What it does, in one sentence.",
      "source": "https://link-to-public-evidence",
      "date": "2026-12-01",
      "exploited": true
    }
  ]
}
```

| `type` | `indicator` |
|---|---|
| `mcp_server` | `serverInfo.name` (or `name@version`), the package or command that starts it, or the host of its URL |
| `package` | `ECOSYSTEM:NAME` (`npm:@scope/pkg`, `pypi:pkg`); optional `versions` list, empty = every version |
| `tool_hash` | Gunter's definition hash, `sha256:HEX` (`gunter tools show SERVER TOOL`) |
| `pattern` | an RE2 regular expression matched against tool definitions |

`severity` is `critical`, `high`, `medium` or `low`. Critical and high
entries block; medium and low are shown as findings. `version` must grow
with every release: Gunter refuses older lists. See `schema.json`.

## Contributing

Open a pull request that adds one entry to `lists/full.json` with **public
evidence** in `source` (an advisory, a write-up, a commit, a package page).
Saltbe reviews every entry before it is published. No evidence, no entry.
Do not include secrets, personal data or working exploit code.

## Signing

Releases are signed with minisign's Ed25519 format (`minisign -S -l`, or
`gunter intel sign`). Gunter verifies the signature with the publisher key it
already trusts before using a list, keeps the last verified copy for offline
use and re-verifies that copy every time it loads it.

Verify by hand:

```sh
minisign -Vm free.json -p saltbe-intel.pub
```

## License

The data is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Attribution: "Gunter Intel by Saltbe and contributors".
