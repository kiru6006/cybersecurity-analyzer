# DOC-02 BA Requirements (Functional + Non-Functional)

Status: DRAFT · Owner: Sr Business Analyst · Trace: `4.md` §1–13, `1.md` §5–7, `3.md`, `2.md`

## 1. Epics (functional)
| Epic | ID range | Summary | Priority |
|---|---|---|---|
| Tenancy & org | FR-ORG-* | Tenants, BUs, departments, teams, users, delegated admin | P0 |
| Asset & identity inventory | FR-AST-* | Assets, apps, services, identities, relationships | P0 |
| Ownership graph | FR-OWN-* | Resolve owner from CMDB/CODEOWNERS/IdP/tags; unowned queue | P0 |
| Ingestion & normalisation | FR-ING-* | Connectors, OCSF mapping, dedup, raw evidence store | P0 |
| Finding 360° | FR-FND-* | Single record with all categories, evidence, history | P0 |
| Classification | FR-CLS-* | 9 category axes, ATT&CK/CWE tagging | P0 |
| Risk engine | FR-RSK-* | Explainable contextual score + confidence + overrides | P0 |
| Remediation & SLA | FR-REM-* | Plans, RACI, SLA, progressive escalation, exceptions | P0 |
| Verification | FR-VER-* | Rescan / control test gate before closure | P0 |
| AI investigation | FR-AI-* | Triage, root cause, remediation suggestions w/ citations | P1 |
| Knowledge graph UI | FR-GRF-* | Blast radius, attack path, dependency views | P1 |
| Governance | FR-GOV-* | Controls, regulatory mapping, evidence packs | P1 |
| Role command centres | FR-ROL-* | Projections per RACI role | P1 |
| Hunting, simulation, FinOps | FR-ADV-* | P2 differentiators | P2 |

## 2. Sample user stories (pattern for DRAFT)
- **FR-FND-001** As a SOC analyst, I open a finding and see domain, surface, origin, ATT&CK, issue type, owner, evidence, risk and status on one screen. *AC:* all 9 axes visible without navigation; evidence links resolve to raw source.
- **FR-OWN-003** As system, when no owner resolves, finding goes to "Unowned" queue and escalates to domain lead within 4h. *AC:* ownership coverage KPI counts it as uncovered.
- **FR-VER-002** As Accountable owner, I cannot mark finding Closed until verification job passes or an approved exception exists.
- **Category query (3.md §6):** "All critical Cloud Security misconfigurations on Production Payment services owned by Team X" in ≤2 clicks.

## 3. Non-functional requirements (locked — D-12)
| ID | Area | PoC target | Enterprise target |
|---|---|---|---|
| NFR-01 | Ingest throughput | 500 events/s | 50k events/s |
| NFR-02 | Assets / graph | 50k nodes, 500k edges | 5M nodes |
| NFR-03 | Concurrent users | 100 | 2,000 |
| NFR-04 | API latency | P95 < 300 ms reads | P95 < 200 ms |
| NFR-05 | Triage freshness | finding visible < 60 s from source | < 10 s |
| NFR-06 | Availability | 99.5% | 99.95% multi-AZ |
| NFR-07 | RPO / RTO | 24h / 8h | 15 min / 1h |
| NFR-08 | Tenancy | strict isolation, tested in CI | + DB-per-tenant option |
| NFR-09 | Residency | India region processing option | per-tenant region pinning |
| NFR-10 | Audit | 100% AI + human actions logged, immutable | WORM storage |
| NFR-11 | Accessibility | WCAG 2.2 AA | + localisation (Hindi, Tamil, …) |
| NFR-12 | Mobile | responsive critical actions (ack/escalate/approve) + step-up MFA | native app optional |
| NFR-13 | Security | OWASP ASVS L2, OWASP LLM Top 10 controls | ASVS L3 |

## 4. Core Acceptance Criteria & Business Rules
- **BR-01 (Ownership Mandatory):** Every ingested finding executes deterministic ownership resolution (`override → CMDB → cloud tag → CODEOWNERS → IdP group`); unresolved items route to `UNOWNED` queue with 4h domain-lead SLA (`4.md` §4, §11).
- **BR-02 (No Unverified Closure):** `lifecycle_stage = CLOSED` requires `verification_job.status = PASSED` OR active `risk_acceptance` (`expires_at > now()`, `approver_id != requester_id`) (`4.md` §9, §12).
- **BR-03 (9-Axis Category Invariant):** Every finding exposes primary/secondary domain, surface[], origin, ATT&CK[], issue_type, impact, RACI, scan_category, and lifecycle_stage (`3.md` §1–4).
- **BR-04 (Separation of Duties):** Destructive remediation approvals and risk exceptions reject requests where `actor_id == requester_id` (`4.md` §12).
- **BR-05 (Citation Gate):** AI agent outputs missing valid `evidence_id` or `graph_edge_id` references fail schema validation and never render as verified root cause (`4.md` §9).

## 5. Traceability Matrix
| Requirement Group | Spec Baseline | Verification Gate |
|---|---|---|
| `FR-ORG-*`, `NFR-08`, `NFR-10` | `4.md` §4, §12; `2.md` G-01 | `backend/tests/test_tenant_isolation.py`, `test_audit_chain.py` |
| `FR-FND-*`, `FR-CLS-*` | `3.md` §2–4; `4.md` §5, §8 | `backend/tests/test_findings_categories.py` |
| `FR-OWN-*`, `FR-REM-*`, `FR-VER-*` | `4.md` §11; `cyber-spec.md` §14 | Workflow state-machine + SoD tests |
| `FR-AI-*`, `NFR-09` | `4.md` §9, §12; `2.md` G-02, G-11 | Prompt-injection & citation contract tests |
