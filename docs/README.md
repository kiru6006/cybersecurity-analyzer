# CyberSentinel AI — Documentation Index

> Enterprise Cybersecurity Intelligence, Accountability & Remediation Platform.
> Not a dashboard. A closed-loop decision engine:
> **Signal → Classify → Evidence → Root cause → Owner → Fix → Approve → Verify → Prevent.**

Status: **ACTIVE — P-8 Harden & Pilot executing** (see [00-plan/IMPLEMENTATION-STATUS.md](00-plan/IMPLEMENTATION-STATUS.md)).

## Source inputs (repo root, kept unchanged)
| File | Content | Used for |
|---|---|---|
| `cyber-brd.md` | Ownership–evidence graph thesis, layered arch, OSS stack, build sequence | Vision, architecture, AI |
| `cyber-spec.md` | Full product spec (25 sections, screens, DB, KPIs, roadmap) | All DOCs |
| `1.md` | Consolidated PRD incl. NFRs | Requirements, NFR |
| `2.md` | Expert gap analysis | Gap-closure backlog |
| `3.md` = `categories.md` | Category-first PRD (identical files) | Taxonomy, data model, UX |
| `4.md` | Final consolidated PRD baseline | Baseline of record |
| `cyber-new.md` | 5-level (`L1–L5`) Master Taxonomy consolidated from 9 infographics | DOC-03, Taxonomy Engine |

## Folder structure
```
docs/
├── README.md                         ← this index
├── 00-plan/                          ← Program-level (Sr Enterprise / Principal Architect)
│   ├── MASTER-PLAN.md                  approach, phases, workstreams, exit gates
│   ├── IMPLEMENTATION-STATUS.md         verified phase status and next sequential item
│   ├── OPEN-DECISIONS.md               decisions needing your confirmation
│   ├── GAP-CLOSURE.md                  2.md gaps → owning doc → phase
│   └── RISK-REGISTER.md                delivery + product risks
├── 01-business/                      ← Sr Business Analyst
│   ├── DOC-01-PRODUCT-VISION.md
│   └── DOC-02-BA-REQUIREMENTS.md       FR + NFR + user stories + acceptance
├── 02-cyber-domain/                  ← Sr Cybersecurity Experts
│   ├── DOC-03-SECURITY-TAXONOMY.md     9 category axes, closure rules
│   └── DOC-04-ROLES-RACI.md
├── 03-architecture/                  ← Sr Enterprise / Principal Architect
│   ├── DOC-05-SYSTEM-ARCHITECTURE.md
│   ├── DOC-07-API-CONTRACTS.md
│   └── adr/ADR-000..007.md           locked architecture decisions
├── 04-data/                          ← Sr Data Architect
│   └── DOC-06-DATABASE-DESIGN.md       Postgres + graph + OCSF + lineage
├── 05-ai/                            ← Sr Python / AI
│   └── DOC-08-AI-AGENTS-WORKFLOWS.md
├── 06-integrations/
│   └── DOC-09-SCANNER-CONNECTORS.md
├── 07-engines/
│   ├── DOC-10-RISK-ENGINE.md
│   └── DOC-11-REMEDIATION-ENGINE.md
├── 08-ux-frontend/                   ← Sr UX Designer + Sr Frontend
│   ├── DOC-12-UI-UX-SCREENS.md
│   └── FRONTEND-ARCHITECTURE.md
├── 09-security-governance/           ← Sr Security Engineer
│   ├── DOC-13-GOVERNANCE-COMPLIANCE.md
│   ├── DOC-14-SECURITY-PRIVACY.md
│   └── THREAT-MODEL.md                 STRIDE + OWASP LLM for the platform itself
├── 10-quality/
│   ├── DOC-15-TESTING-EVALUATION.md
│   └── DOC-16-DEMO-DATA.md             synthetic banking enterprise
└── 11-operations/
    ├── DOC-17-DEPLOYMENT-OPERATIONS.md
    └── P8-07-STAGING-DRILL-RUNBOOK.md
```

## Reading order
1. `00-plan/MASTER-PLAN.md` → 2. `00-plan/OPEN-DECISIONS.md` → 3. DOC-01 → DOC-03 → DOC-05 → DOC-06 → rest.

## Document status legend
`PLAN` = outline · `DRAFT` = baseline spec ready for build (current) · `APPROVED` = verified in pilot.
