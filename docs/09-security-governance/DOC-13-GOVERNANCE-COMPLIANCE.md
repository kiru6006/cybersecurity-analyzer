# DOC-13 Governance & Compliance

Status: PLAN · Owner: Sr Security Engineer (GRC) · Source: `cyber-spec.md` §20, `4.md` §12

## Frameworks (imported control libraries)
NIST CSF 2.0 · ISO 27001:2022 · CIS Controls v8 · SOC 2 · **India:** DPDP Act 2023, CERT-In directions (incident reporting), RBI cyber framework, SEBI CSCRF. Applicability + timelines configured per tenant — never hardcoded.

## Capabilities
- Control library + mapping: finding → control → obligation.
- Control effectiveness tests (from verification engine).
- Risk exceptions: mandatory expiry, approver, compensating controls, review reminders.
- Breach clock: regulatory notification timers (configurable) on Data Breach issue type.
- Evidence packs: signed export (hash manifest) for audit/regulator/law enforcement.
- Audit trail: every AI + human decision, immutable, queryable.
- DPDP: data subject request linkage, PII catalogue, cross-border transfer log.
- Maturity scoring vs NIST CSF/CIS (P2).

## To complete for DRAFT
Control-mapping data format · exception workflow spec · evidence pack format.
