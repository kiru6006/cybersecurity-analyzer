# Master Plan & Approach — CyberSentinel AI

Status: ACTIVE · Owner: Principal Architect · Baseline: `4.md` + `3.md` (category-first) + gap closure from `2.md` · Execution: [`IMPLEMENTATION-STATUS.md`](IMPLEMENTATION-STATUS.md)

## 1. Analysis summary of source docs
- **Agreement across all sources:** entity-centric *ownership–evidence graph first, AI second*; closed loop to *verified* closure; specialist agents with human approval gates; integrate scanners, never rebuild; OCSF normalisation; contextual risk (KEV/EPSS/business criticality > CVSS).
- **Resolved conflicts (locked in `OPEN-DECISIONS.md` & ADR-001..007):**
  1. Frontend locked to **React 19 + TypeScript + Vite + Tailwind CSS + shadcn/ui** (ADR-001).
  2. Event store locked to **PostgreSQL + S3/MinIO raw payloads** in PoC, OpenSearch at scale (ADR-003).
  3. Graph locked to **PostgreSQL relational graph behind `GraphRepository`**, Neo4j on >200 ms 4-hop trigger (ADR-002).
  4. Event bus locked to **Redis Streams** with idempotency keys in PoC, Redpanda at scale (ADR-004).
- **Duplicates:** `3.md` ≡ `categories.md` (byte-identical) — keep one as source.
- **Gaps (2.md):** multi-tenancy, DPDP/residency, NFR numbers, HA/DR, streaming guarantees, chain of custody, AI self-governance, playbook lifecycle, FP feedback loop, mobile on-call → tracked in `GAP-CLOSURE.md`.

## 2. Guiding principles (non-negotiable)
1. Graph before AI. Ownership comes from graph edges (CMDB, CODEOWNERS, IdP groups, cloud tags) — never from LLM guess.
2. Every AI claim cites graph path + raw evidence ID. No citation → not displayed as fact.
3. No destructive action without human approval + rollback plan.
4. No closure without independent verification (rescan / control test).
5. Category-native: every record carries all 9 category axes (DOC-03).
6. Logs/tool output = untrusted input (prompt-injection defence). PII redacted before any external LLM call.
7. Modular monolith first; extract services only on proven need.
8. Measure outcomes (MTTR, verified closure, ownership coverage), not alert counts.

## 3. Approach — phases & exit gates
| Phase | Weeks | Scope | Exit gate |
|---|---|---|---|
| **P-0 Specs** | 0–2 | Approve DOC-01…17 to `DRAFT`, close OPEN-DECISIONS | Signed decisions, role matrix, NFR numbers |
| **P-1 Foundation** | 1–2 | Repo, CI, auth (Keycloak/OIDC), tenant + org model, RBAC/OPA skeleton, audit log | Login, tenant isolation test green |
| **P-2 Graph & 360°** | 3–4 | Asset/identity/ownership graph, Finding 360°, Asset 360° APIs + UI | Any finding → owner path in ≤2 clicks |
| **P-3 Connectors** | 5–6 | Wazuh, Trivy, Prowler (+ file import), OCSF normaliser, dedup | 3 sources live, normalised, deduped |
| **P-4 Risk & TI** | 7–8 | KEV/EPSS/ATT&CK enrichment, correlation, explainable risk score | Top-10 exposures with owner + rationale |
| **P-5 Workflow** | 9–10 | RACI engine, remediation plans, SLA, escalation, notifications | Alert→ticket→SLA escalation demo |
| **P-6 AI agents** | 11–12 | Triage, Root-Cause, Remediation agents (LangGraph, cited) | Eval accuracy ≥ target vs labelled set |
| **P-7 Verify & GRC** | 13–14 | Verification engine, control mapping, exceptions, evidence packs | Closed loop with verified closure |
| **P-8 Harden & Pilot** | 15–16 | Pen test, AI red-team, load test, demo dataset pilot | Security sign-off, KPIs baselined |

Priority (80/20): **P0** 360° views, connectors, risk, ownership+remediation, verification · **P1** AI investigation, knowledge graph UI, compliance · **P2** hunting, simulation, FinOps, air-gap, autonomous remediation.

## 4. Workstreams & role ownership
| Workstream | Lead role | Docs |
|---|---|---|
| Product & requirements | Sr Business Analyst | DOC-01, DOC-02 |
| Cyber domain & taxonomy | Sr Cybersecurity Expert | DOC-03, DOC-04, DOC-10 |
| Architecture & APIs | Sr Enterprise / Principal Architect | DOC-05, DOC-07, ADRs |
| Data | Sr Data Architect | DOC-06 |
| Backend & AI | Sr Python Engineer | DOC-08, DOC-09, DOC-11 |
| UX & frontend | Sr UX Designer, Sr Frontend | DOC-12, FRONTEND-ARCHITECTURE |
| Platform security & GRC | Sr Security Engineer | DOC-13, DOC-14, THREAT-MODEL |
| Quality & demo | QA + all | DOC-15, DOC-16 |
| Ops | Architect + SRE | DOC-17 |

## 5. Target repo layout (after confirmation)
```
cybersecurity-analyzer/
├── docs/                    specs (this folder)
├── backend/                 Python 3.12, FastAPI, modular monolith
│   └── app/{core,tenancy,auth,assets,findings,graph,connectors,normalize,
│            enrich,risk,ownership,workflow,remediation,verification,
│            governance,evidence,ai_agents,audit,api}
├── frontend/                React 19 + TS + Vite + Tailwind + shadcn/ui (ADR-001)
│   └── src/{app,features/{command-center,finding-360,asset-360,graph,
│            exposures,remediation,threat-intel,governance,admin},components,lib}
├── connectors/              scanner adapters + fixtures
├── demo-data/               synthetic banking enterprise generator
├── deploy/                  docker-compose, helm, terraform
└── .github/workflows/       CI (lint, test, SAST, SCA, secrets, SBOM)
```

## 6. Definition of done (per doc → DRAFT)
Scope/out-of-scope · requirements with IDs · acceptance criteria · open questions · traceability to `4.md` sections.

## 7. Execution status
- **P-0 Specs:** Completed — `OPEN-DECISIONS.md` locked, ADR-001..007 authored, DOC-01..17 promoted to `DRAFT`.
- **P-1 Foundation:** Completed — FastAPI modular monolith (`tenancy`, `auth`, `rbac`, `audit`, `findings`) + React 19 Command Centre shell + CI + Compose.
- **P-2 Graph & 360°:** Completed — `GraphRepository` (`graph_nodes`/`graph_edges`), `002_p2_graph_rls.sql`, `Asset 360°` API/drawer, multi-hop blast-radius subgraph, Weak-Link choke-point ROI engine, and interactive SVG Knowledge Graph Explorer (`Finding 360° ↔ Asset 360°` ≤2 clicks).
- **P-3 Connectors:** Completed — Wazuh (`2004`), Trivy (`2002`), and Prowler (`2003`) OCSF normalisers, SHA-256 fingerprint deduplication, closed-to-reopened regression handling, HMAC webhook + 300 s replay guard, DLQ capture, `003_p3_connectors_rls.sql`, and React 19 Scan Intelligence Centre (coverage % + blind-spot detector).
- **P-4 Risk & TI:** Completed — Explainable 7-factor Contextual Risk Engine (`DOC-10`) with floor overrides + interactive simulator, CISA KEV/EPSS + Threat Actor campaign correlation (`004_p4_risk_and_ti_rls.sql`), Finding 360° factor breakdown, and React 19 Threat Intelligence & Risk Lab workspace.
- **P-5 Workflow:** Completed — Versioned Playbook Registry with `BR-04` SoD publish gate, Remediation Plans with dependency blockers & prevention controls, idempotent progressive SLA Escalation Engine (`UNOWNED_4H`, `80_PCT_WARNING`, `BREACH`), departed-employee owner re-routing, Jira/ServiceNow/Slack write-back (`005_p5_remediation_rls.sql`), and `cyber-new.md` `L1–L5` Master Taxonomy integration.
- **P-6 AI Agents:** Completed — 4-stage Specialist AI Investigation Pipeline (`AI Security Guard`, `SOC Triage`, `Root-Cause Graph`, `Playbook Planner`), DPDP PII/secret redactor, `<untrusted_evidence>` prompt-injection neutralizer, mandatory `BR-05` ground-truth citation gate, structured TP/FP analyst feedback loop (`006_p6_ai_agents_rls.sql`), and React 19 AI Copilot & Self-Governance Scorecard UI.
- **P-7 Verify & GRC:** Completed — Control Library (`DPDP`, `CERT-In 6h`, `RBI`, `ISO 27001`, `OWASP LLM`), live framework posture & control drift engine, time-bound `RiskAcceptance` exceptions with `BR-04` SoD & automatic expiry reopen sweep, statutory Breach Notification Clocks, and HMAC-signed JSON-LD Chain-of-Custody Evidence Pack exporter (`007_p7_governance_rls.sql`).
- **P-8 Harden & Pilot:** In progress — application hardening, degraded-mode reporting, the deterministic enterprise topology and complete pilot scenario corpus, the local NFR/pilot evaluation harness, remotely verified security/supply-chain CI gates, and the scored AI red-team corpus are implemented. **P8-07 scale, concurrency and recovery tooling is ready but awaits isolated staging evidence.** At the user's direction, P8-08 accessibility/mobile implementation proceeded out of sequence: local Playwright + axe checks pass, but remote CI and the remaining manual/Better Design review evidence must close before it is complete. P8-09 and specification promotion remain blocked. See [`IMPLEMENTATION-STATUS.md`](IMPLEMENTATION-STATUS.md).
