# DOC-12 UI/UX Screens & Navigation

Status: DRAFT · Owner: Sr UX Designer · Trace: `cyber-spec.md` §8–11, `3.md` §3, `4.md` §8, ADR-001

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

## Design System & Interaction States
- **Palette & Tokens:** Slate/zinc command surface, semantic severity badges (`critical`, `high`, `medium`, `low` with text + icon, never colour-only), monospace for hashes/CVEs/ATT&CK IDs.
- **3-Pane Layout:** Left navigation + Role Switcher · Centre Category Pivot Bar (9 axes synced to URL query params) + Workspace Table/Cards · Right Slide-Over Drawer for Finding 360° & Approval Gates.
- **Mandatory States:** Skeleton loading, explicit empty-filter reset CTA, offline/SSE-reconnecting banner, and denied-permission explanation card (e.g. `platform_admin` finding isolation).

## P8-08 accessibility and mobile implementation

The existing CyberSentinel visual system is preserved. Finding 360° and Asset 360°
drawers now trap and restore focus, close with Escape, lock background scrolling and
make the background inert while open. Table records expose native button actions,
scroll regions are keyboard-focusable, the skip link and critical controls meet the
44px mobile target, and reduced-motion preferences disable smooth scrolling.

At 390px the Finding 360° footer keeps acknowledge, escalate, approve, verify and close
actions visible in a wrapping sticky action area. The backend adds a tenant-safe,
permission-checked and idempotent manual escalation endpoint with an audit event. Local
Playwright + axe checks pass at 390px and 1440px, and the same suite passed in
[GitHub Actions run 47386762358](https://github.com/kiru6006/cybersecurity-analyzer/actions/runs/47386762358).
P8-08 remains verification pending until the incomplete Better Design
comprehension/geometry review is resolved; the service quota was exhausted before the
final recheck.
