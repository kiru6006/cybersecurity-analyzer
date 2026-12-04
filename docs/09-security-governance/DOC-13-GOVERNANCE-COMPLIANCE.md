# DOC-13 Governance & Compliance

Status: DRAFT · Owner: Sr Security Engineer (GRC) · Trace: `cyber-spec.md` §20, `4.md` §12, `2.md` G-02, G-06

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

## Evidence Pack & Exception Schema
- `RiskAcceptance`: `{id, tenant_id, finding_id, requester_id, approver_id, justification, compensating_controls[], expires_at, status}` (`approver_id != requester_id`, max 90 days before mandatory review).
- `CustodyManifest`: JSON-LD bundle `{tenant_id, generated_at, framework, records:[{id, sha256, prev_hash}], manifest_sha256}` verifiable offline via `POST /api/v1/audit/verify`.
