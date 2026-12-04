# DOC-01 Product Vision

Status: DRAFT · Owner: Sr Business Analyst · Trace: `4.md` §1, `1.md` §1, `cyber-brd.md`

## Vision
CyberSentinel AI sits **above** existing detection tools (SIEM, EDR, CSPM, SAST…) and turns every signal into a defensible, owned, verified outcome. It is a *responsibility engine disguised as a security tool*; moat = completeness of the ownership–evidence graph.

## The 16 questions every finding must answer
Problem · Detection · Origin/entry point · Classification · Evidence · Root cause · Blast radius · Business impact · Responsibility · Accountability · Solution · Priority · Progress · Verification · Prevention · Compliance.

## Positioning
Combines selected capabilities of SIEM, SOAR, CTEM, ASPM, GRC, AI Security Copilot — competes as peer in none.

## Target users (primary)
CISO, SOC L1–L3, AppSec, Cloud/DevSecOps, IAM, GRC/DPO, Business asset owner.

## In scope (PoC)
Banking demo enterprise; Finding 360°, Asset 360°, ownership graph, 3 connectors, risk engine, RACI/SLA, 3 AI agents, verification, DPDP/RBI/CERT-In mapping.

## Out of scope (PoC)
Building scanners, autonomous remediation, MSSP billing, native mobile apps, OT protocol parsing.

## Success (business outcomes)
- ≥95% findings with valid owner (ownership coverage)
- ≥30% MTTR reduction vs baseline on demo scenarios
- 100% closures backed by verification evidence
- AI recommendation acceptance ≥60%, factual accuracy ≥90% on eval set

## Personas & Jobs-to-be-Done
| Persona | Core Job | Primary Workspace | Success Metric |
|---|---|---|---|
| CISO | Prove risk reduction & SLA accountability per BU/domain | Executive Command Centre | Critical exposure age, verified closure % |
| SOC L1–L3 Analyst | Triage correlated findings with cited evidence & blast radius | Cyber Defence + Finding 360° | MTTA < 15m, FP rate reduction |
| AppSec / Cloud Eng | Fix reachable code/IaC exposure with exact repo/resource context | Owner Remediation Queue | MTTR within SLA, 0 reopened fixes |
| GRC / DPO | Map findings to DPDP/RBI/CERT-In/ISO controls & export custody packs | Governance & Compliance | 100% exception expiry compliance |
| Business Asset Owner | Approve disruptive fixes or time-bound risk exceptions | Service Risk View | 0 unowned production assets |

## Traceability
Maps to `4.md` §1 (16 questions), §13 (KPIs), §16 (differentiator).
