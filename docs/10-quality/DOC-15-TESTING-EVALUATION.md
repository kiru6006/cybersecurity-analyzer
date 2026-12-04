# DOC-15 Testing & Evaluation

Status: DRAFT · Owner: QA + AI Engineer · Trace: `cyber-spec.md` §21, `2.md` G-09, G-11

Implementation: **P8-03 complete locally**. Run `cd backend && .venv/bin/python
scripts/run_pilot_evaluation.py` for a machine-readable gate report. This local harness
checks a normalizer component budget, read P95, source-to-visible freshness, response
hardening, audit integrity and degraded-mode readiness. It explicitly does not prove
end-to-end 500 eps ingest, 100-user concurrency, multi-node capacity, penetration
resistance, recovery, or WCAG;
those remain P8-05…P8-08 in `docs/00-plan/IMPLEMENTATION-STATUS.md`.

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
