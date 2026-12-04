# DOC-12 UI/UX Screens & Navigation

Status: PLAN · Owner: Sr UX Designer · Source: `cyber-spec.md` §8–11, `3.md` §3, `4.md` §8

## UX principles
1. Decision, not metric: every high-priority card shows *Problem → Evidence → Root cause → Fix → Owner → Impact of fix → Confidence*.
2. Chain traversal everywhere: Finding → Asset → App → Business service → Owner → Remediation → Verification → Compliance.
3. Category pivot bar (9 axes) global and persistent in URL (shareable views).
4. Role views = projections of same data, not separate dashboards.
5. AI content visually distinct, always with citations + confidence; "show evidence" one click.
6. Dense, keyboard-first for analysts; calm, summarised for execs. Dark + light themes. WCAG 2.2 AA.

## Information architecture (12 modules)
Executive Command Centre · Cyber Defence (SOC queue, incidents) · Asset Intelligence (Asset 360°, graph) · Exposure Management · Identity Intelligence · App/Infra Intelligence · Threat Intelligence (ATT&CK matrix) · Remediation (queue, approvals, verification) · Governance (controls, exceptions, evidence) · AI Intelligence (runs, scorecards) · Scan Intelligence Centre · Administration.

## P0 screens
| Screen | Key content |
|---|---|
| Executive Command Centre | Risk score by domain/BU, weak links, SLA breaches, ownership coverage, verified closure |
| Finding 360° (hero) | Header (title, risk, SLA clock) · category chips (9 axes) · evidence tab · graph mini-view · AI investigation panel · RACI · remediation plan · verification · timeline |
| Asset 360° | Attributes, owners, findings, relationships graph, controls |
| Exposure list | Ranked table, column per axis, saved views |
| Remediation queue + approval drawer | 3-pane: queue · investigation · action/approval |
| Unowned queue | Findings lacking owner, suggested owners with confidence |

## Later
Hunting workspace, simulation/tabletop, FinOps, mobile on-call (ack/escalate/approve with step-up MFA), localisation.

## Deliverables for DRAFT
User journeys per persona (5 use cases from spec §15) · wireframes · design tokens · component inventory · empty/error/loading states.
