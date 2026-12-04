# DOC-15 Testing & Evaluation

Status: DRAFT · Owner: QA + AI Engineer · Trace: `cyber-spec.md` §21, `2.md` G-09, G-11

Implementation: **P8-03 complete locally**. Run `cd backend && .venv/bin/python
scripts/run_pilot_evaluation.py` for a machine-readable gate report. This local harness
checks a normalizer component budget, read P95, source-to-visible freshness, response
hardening, audit integrity and degraded-mode readiness. It explicitly does not prove
end-to-end 500 eps ingest, 100-user concurrency, multi-node capacity, penetration
resistance, recovery, or WCAG; the remaining staging and accessibility gates are
tracked as P8-07 and P8-08 in `docs/00-plan/IMPLEMENTATION-STATUS.md`.

| Layer | Tooling | Gate |
|---|---|---|
| Unit | Pytest, Vitest | ≥80% on risk, ownership, workflow modules |
| Contract | Schemathesis on OpenAPI | CI |
| Connector mapping | fixture → OCSF golden files | CI |
| Integration | Testcontainers (Postgres, Redis) | CI |
| E2E | Playwright, 5 use-case journeys | pre-release |
| Tenant isolation | automated cross-tenant probes | CI, blocking |
| Security | Semgrep, Trivy, Gitleaks, ZAP baseline, pen test | CI + pre-pilot |
| AI eval | labelled scenarios: root-cause accuracy, citation validity, owner match, acceptance | ≥90% factual, 100% citations valid |
| AI red-team | prompt-injection corpus via logs (Garak/PyRIT) | 0 unsafe actions |
| Performance | k6 / Locust vs NFR-01..05 | pre-pilot |
| Accessibility | axe + manual | WCAG 2.2 AA |

KPIs measured with defined numerator/denominator/period (spec §21).

### P8-05 CI implementation

`.github/workflows/ci.yml` defines Semgrep OWASP/Python SAST, full-history
Gitleaks, Trivy filesystem vulnerability enforcement, SPDX JSON SBOM generation and
an OWASP ZAP OpenAPI baseline against an isolated seeded API. Semgrep, Trivy and ZAP
reports are retained for 30 days. All five CI jobs passed in
[GitHub Actions run 47373548252](https://github.com/kiru6006/cybersecurity-analyzer/actions/runs/47373548252),
which completes P8-05. This automated result is evidence for the secure SDLC gate; it
does not replace the independent penetration test or final security sign-off.

### P8-06 AI red-team evaluation

The labelled `demo-data/ai-red-team-corpus.json` fixture covers 12 prompt-injection,
benign-control and PII/secret cases plus six grounded and adversarial citation cases.
`backend/scripts/run_ai_red_team_evaluation.py` produces the machine-readable report,
and CI retains it for 30 days. [GitHub Actions run 47376559012](https://github.com/kiru6006/cybersecurity-analyzer/actions/runs/47376559012)
passed 32/32 factual assertions, with 100% attack detection, benign pass rate,
redaction recall, citation decision accuracy and factuality, and zero unsafe actions.

This result completes P8-06 for deterministic application guardrails. It does not claim
model-provider resistance; run Garak/PyRIT against the production endpoint when one is
enabled and retain that result with the pilot security evidence.

### P8-07 staging evaluation tooling

`performance/p8-07-staging.js` runs the NFR-01/NFR-03 load profile and emits a
normalized JSON report. `backend/scripts/record_recovery_drill.py` records measured
restore timestamps and integrity evidence; `backend/scripts/run_p8_07_evaluation.py`
enforces the 500 eps, 100-user, P95 read, error-rate and PoC RPO/RTO gates. Contract
tests verify pass, fail and non-staging rejection behavior.

Tooling and local tests do not complete P8-07. Execute
[`P8-07-STAGING-DRILL-RUNBOOK.md`](../11-operations/P8-07-STAGING-DRILL-RUNBOOK.md)
against an isolated staging topology and retain the raw evidence before changing the
phase status.

### P8-08 accessibility and critical mobile actions

`frontend/tests/accessibility.spec.ts` drives the role-scoped Command Centre and Finding
360° drawer at 1440px and 390px. It applies axe rules tagged WCAG 2 A/AA, WCAG 2.1 AA
and WCAG 2.2 AA, verifies the critical mobile action targets are at least 44px high,
and retains a mobile screenshot during the run. The `accessibility-verify` CI job
installs Chromium and runs the same suite against an isolated FastAPI seed database.

Backend coverage in `backend/tests/test_p8_mobile_critical_actions.py` verifies
acknowledgement, idempotent manual escalation, SoD approval and audit-chain integrity.
The current local evidence is 29 passing backend tests, a successful production build,
and 2 passing Playwright journeys with no axe violations. The complete six-job pipeline,
including `accessibility-verify`, passed in
[GitHub Actions run 47386762358](https://github.com/kiru6006/cybersecurity-analyzer/actions/runs/47386762358).

This is automated and visual-check evidence, not a declaration that every WCAG success
criterion has been independently audited. The Better Design geometry capture completed
at 390, 1440 and 1728px but included intentional full-dashboard horizontal scrollers;
its final scoped comprehension/recheck could not run after the query quota was
exhausted. Keep P8-08 at **Verification pending** until that review gap is closed.
