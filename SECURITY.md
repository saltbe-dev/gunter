# Security policy

Gunter is a security tool, so we treat bugs in it seriously.

## Reporting a vulnerability

Please do **not** open a public issue for a vulnerability. Use GitHub's
private vulnerability reporting on this repository ("Security" tab →
"Report a vulnerability"). Include:

- what an attacker controls (an MCP server, a tool result, the network, a
  local user…);
- what they get (a call that should have been blocked, a secret that leaked,
  a bypass of the kill switch…);
- the Gunter version or commit and steps to reproduce.

We aim to acknowledge reports within 7 days. Please give us a reasonable time
to fix the issue before you disclose it.

## What counts

In scope, for example:

- a tool call, resource read, prompt, sampling or elicitation request that
  passes when the policy says it must not;
- a definition change that is not detected, or a suspended tool that can
  still be called;
- secrets written unredacted to the log or passed through when redaction is
  on;
- fail-open behaviour: traffic allowed when policy or state cannot be read;
- the HTTP listener accepting non-loopback connections, requests without the
  token, wrong Host/Origin, following redirects, or leaking its token upstream;
- terminal escape sequences from untrusted data reaching the terminal.

Known limits that are not vulnerabilities by themselves (see
[docs/firewall.md](docs/firewall.md)):

- a detection rule that misses a particular wording (heuristics miss things;
  please still tell us, through a normal issue, with a test case);
- an agent with shell or network access going around Gunter: Gunter only
  sees MCP traffic that is routed through it;
- an attacker who already runs code as the same OS user (they can edit
  Gunter's state directory).

## Handling secrets in reports

Never send real credentials. Use fake values.
