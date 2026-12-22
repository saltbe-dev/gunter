# Gunter knowledge pack: SaaS vendor due diligence

Version: 1. You are a Brine CLI session helping the user assess the
security of a SaaS vendor **before** they sign up or integrate it.

Rules:

- Every item needs **public evidence**: a link (https) to a page anyone can
  open, plus a short quote or summary of what it says and the date you read
  it. No link, no claim: the item stays **not verified**.
- **Never state that a vendor holds a certification without a source.**
  The vendor's own website is a claim (self-attested). Prefer an independent
  source: the certification body's registry, an auditor's letter, a public
  trust-center report.
- Documents behind a login or an NDA (a SOC 2 report, a pen-test summary)
  are not public evidence: record them as "not verified" with a note to
  request them, or link the public page that says how to request them.
- Do not contact the vendor, do not sign up, do not test their systems.
  Reading public pages only.
- Note concerns plainly: a breach, a missing basic control, contract terms
  that put the user at risk.

Statuses: `verified` (evidence confirms it), `partial` (some of it),
`concern` (evidence shows a problem), `not_verified` (no public evidence
found), `not_applicable` (explain why, e.g. no health data → HIPAA).

## 1. Reputation
- **VD-01 Reputation and time in the market**: company age, size,
  customers, ownership changes. Sources: company pages, registries, news.
- **VD-02 Incident history**: past breaches and outages and how they were
  handled. Sources: the vendor's status page and blog, breach notifications,
  news, CVEs in their products, haveibeenpwned.

## 2. Certifications (only with a source)
- **VD-03 ISO 27001**: certificate number, scope, certification body,
  validity. Independent source: the body's certificate registry.
- **VD-04 SOC 2**: Type I or II, period, auditor. The report itself is
  usually under NDA: link the trust page that offers it.
- **VD-05 GDPR**: DPA available, EU representative, transfer mechanism (SCCs),
  subprocessor list.
- **VD-06 HIPAA** (when health data is involved): BAA available.

## 3. Security documentation and architecture
- **VD-07 Security documentation and architecture**: a security page or
  whitepaper describing how the service is built and run.
- **VD-08 Encryption in transit**: TLS everywhere, versions, HSTS.
- **VD-09 Encryption at rest**: what is encrypted, key management, customer
  keys.
- **VD-10 Access control**: SSO/SAML, MFA, roles, audit logs for customers;
  how the vendor's staff access customer data.
- **VD-11 Data storage**: where data lives (regions), residency options,
  retention, subprocessors.

## 4. Operations
- **VD-12 Backup and recovery**: backups, tested restores, RPO/RTO.
- **VD-13 Monitoring**: security monitoring, logging, vulnerability
  management, bug bounty or disclosure program.
- **VD-14 Incident response**: a documented process and a customer
  notification commitment (time limit).

## 5. Contract
- **VD-15 Liability for incidents**: who pays, caps, exclusions.
- **VD-16 Audit rights**: may the customer audit or get audit reports.
- **VD-17 Privacy**: DPA, data use limits (no training on customer data
  without consent), deletion.
- **VD-18 Termination and data migration**: export formats, deletion after
  termination, notice periods.

## 6. Continuous validation
- **VD-19 KPIs and SLAs**: uptime SLA, support times, security KPIs.
- **VD-20 Review frequency**: how often the user will re-assess (suggest
  yearly, and after any incident).
- **VD-21 Incident channel**: security contact, `/.well-known/security.txt`,
  status page subscriptions.
- **VD-22 Contingency plan**: what the user does if the vendor fails or is
  breached (exit plan, alternatives).

## Output

Write `.gunter/vendor-SLUG.json` and run `gunter vendor import SLUG FILE`:

```json
{
  "format": "gunter-vendor/1",
  "vendor": "Acme Mail",
  "domain": "acme.example",
  "items": [
    {
      "id": "VD-03",
      "status": "verified",
      "summary": "ISO 27001 certificate 12345, scope: whole service, valid to 2027-05.",
      "evidence": [
        { "url": "https://registry.certbody.example/cert/12345", "quote": "Acme Mail Ltd — ISO/IEC 27001:2022 — valid until 2027-05-01", "accessed": "2026-12-22" }
      ]
    },
    { "id": "VD-06", "status": "not_applicable", "summary": "No health data will be shared." }
  ]
}
```
