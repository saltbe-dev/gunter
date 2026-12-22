# Vendor due diligence

Before you sign up for or integrate a SaaS, Gunter helps you check it. Gunter
holds the checklist, the rules and the report. The research (reading the
vendor's public pages, registries, news) is done by your own CLI session,
guided by the knowledge pack `vendor-due-diligence`. Gunter never calls a
language model and never contacts the vendor.

## Flow

```sh
gunter vendor new "Acme Mail" --domain acme.example   # 22 items, all "not verified"
gunter vendor prompt acme-mail > prompt.md            # give this to your CLI session
# the session writes .gunter/vendor-acme-mail.json (format gunter-vendor/1)
gunter vendor import acme-mail .gunter/vendor-acme-mail.json
gunter vendor set acme-mail VD-08 verified --url https://acme.example/security --quote "TLS 1.2+"
gunter vendor report acme-mail [--format md|json] [--out report.md]
gunter vendor list
```

Assessments live in `~/.gunter/vendors/ID.json`.

## Checklist

| Area | Items |
|---|---|
| Reputation | VD-01 time in the market, VD-02 incident history |
| Certifications | VD-03 ISO 27001, VD-04 SOC 2, VD-05 GDPR, VD-06 HIPAA (when applicable) |
| Security documentation | VD-07 docs and architecture, VD-08 encryption in transit, VD-09 at rest, VD-10 access control, VD-11 data storage |
| Operations | VD-12 backup and recovery, VD-13 monitoring, VD-14 incident response |
| Contract | VD-15 liability, VD-16 audit rights, VD-17 privacy, VD-18 termination and data migration |
| Continuous validation | VD-19 KPIs and SLAs, VD-20 review frequency, VD-21 incident channel, VD-22 contingency plan |

Statuses: `verified`, `partial`, `concern`, `not_verified`, `not_applicable`
(needs a reason).

## Rules Gunter enforces on import

- **No evidence, not verified.** `verified`, `partial` or `concern` without a
  public link is stored as `not_verified`, with a note and a warning.
- **Evidence is a public https link.** `http://`, IP addresses, `localhost`,
  `.local`/`.internal` hosts and links with credentials are dropped.
- **Own site vs independent source.** A link on the vendor's domain (or a
  subdomain) is the vendor's own claim. A certification whose only evidence
  is the vendor's own site is reported as *"Claimed by the vendor (not
  independently confirmed)"*, never as held. Other items say *"Verified
  (vendor's own documentation)"*.
- Text is cleaned and secrets are redacted before they are stored.
- Unknown items, statuses or fields, a different domain or a wrong format
  reject the whole import.

## Admin API (Brine)

| Route | |
|---|---|
| `GET /v1/vendors` | assessments with summaries |
| `POST /v1/vendors` `{"name","domain"}` | start one |
| `GET /v1/vendors/{id}` | assessment + summary |
| `GET /v1/vendors/{id}/prompt` | knowledge pack + open items (Markdown) |
| `POST /v1/vendors/{id}/import` | body `gunter-vendor/1`; returns warnings and summary |
| `GET /v1/vendors/{id}/report` | Markdown report |

The `bridge` client has `VendorNew`, `Vendors`, `VendorPrompt`,
`VendorImport` and `VendorReport`.

## Limits

- Gunter checks the shape of the evidence, not its truth: it cannot tell if
  a page really says what the quote says. The report shows every link so a
  person can check.
- Documents under NDA (SOC 2 reports, pen-test summaries) are not public
  evidence; the item stays not verified with a note to ask for them.
- Organisation metrics (staff 2FA, training, cost per incident) are out of
  scope, as the spec says.
