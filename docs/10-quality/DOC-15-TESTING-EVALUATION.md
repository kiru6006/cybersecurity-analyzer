# DOC-15 Testing & Evaluation

Status: DRAFT · Owner: QA + AI Engineer · Trace: `cyber-spec.md` §21, `2.md` G-09, G-11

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
