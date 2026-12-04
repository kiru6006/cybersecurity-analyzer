# DOC-11 Remediation, SLA & Escalation Engine

Status: PLAN · Owner: Sr Python Engineer + Sr BA · Source: `cyber-spec.md` §14, `4.md` §11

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

## To complete for DRAFT
State machine spec · SLA calendar/business-hours rules · notification templates.
