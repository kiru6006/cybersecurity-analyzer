# DOC-11 Remediation, SLA & Escalation Engine

Status: DRAFT · Owner: Sr Python Engineer + Sr BA · Trace: `cyber-spec.md` §14, `4.md` §11

## Lifecycle
New → Triaged → Assigned → In remediation → Pending verification → Closed | Accepted (exception) | Reopened.

## SLA policy (default, by risk band)
| Band | Ack | Remediate |
|---|---|---|
| Critical | 1h | 24h–72h |
| High | 4h | 7d |
| Medium | 1d | 30d |
| Low | 3d | 90d |

## Progressive escalation
Ack overdue → R's manager · 50% SLA → reminder · 80% → A + domain lead · breach → CISO dashboard + exec digest · verification fail → reopen + A.

## Special cases
Unknown owner · employee departure (IdP leaver event re-routes) · cross-team dependency · vendor blocker · budget constraint · exception expiry.

## Playbook lifecycle
Draft → test (simulation on demo data) → approve (SoD) → publish (versioned) → measure (success rate, time-to-fix) → retire.

## Approval gates
Disruptive or destructive actions require approver ≠ requester, rollback plan, change window; stored with evidence.

## Allowed State Transitions
- `new → triaged → assigned → in_remediation → pending_verification → closed`
- `assigned | in_remediation → accepted` (requires active `RiskAcceptance` with `approver_id != requester_id` and `expires_at <= +90d`)
- `pending_verification → reopened` (on failed verification rescan)
- `closed → reopened` (on regression detection matching fingerprint)
- Critical/High SLAs tick 24×7 wall-clock; Medium/Low SLAs tick tenant business hours.
