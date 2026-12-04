# DOC-07 API & Event Contracts

Status: DRAFT · Owner: Principal Architect + Sr Python · Trace: `cyber-spec.md` §18, ADR-005

## Conventions
REST, OpenAPI 3.1 generated from FastAPI; `/api/v1`; cursor pagination; RFC 9457 problem+json errors; tenant from token (never from path); idempotency-key header on POST; ETag optimistic locking on finding updates. SSE `/api/v1/stream` for live updates.

## Core resources (P0)
| Method | Path | Purpose |
|---|---|---|
| GET | /findings?domain=&surface=&origin=&technique=&issue_type=&impact=&owner=&scan=&stage= | Category-pivot list |
| GET | /findings/{id} | Finding 360° aggregate |
| PATCH | /findings/{id} | Triage/stage change (audited) |
| GET | /findings/{id}/graph?depth= | Blast radius subgraph |
| GET | /assets/{id} | Asset 360° |
| GET | /owners/{id}/queue | Role/owner queue |
| POST | /remediations | Create plan |
| POST | /approvals/{id}:decide | Approve/reject (SoD enforced) |
| POST | /verifications | Trigger rescan/control test |
| POST | /exceptions | Time-bound risk acceptance |
| POST | /ingest/{connector} | Webhook ingest (HMAC signed) |
| GET | /metrics/kpis?group_by=domain | KPI breakdowns |
| POST | /ai/investigations | Start agent run (returns run id) |
| GET | /ai/investigations/{id} | Cited output + status |

## Domain events (bus)
`finding.created|updated|correlated`, `owner.resolved|unresolved`, `risk.scored`, `remediation.planned`, `approval.requested|decided`, `sla.breaching|breached`, `verification.passed|failed`, `finding.closed|reopened`. Envelope: `{event_id, tenant_id, type, version, occurred_at, subject_id, payload, trace_id}`.

## Auth, Webhook Signing & Error Contract
- **P-1 Auth & Tenancy Endpoints:** `POST /api/v1/auth/token` (dev/OIDC exchange), `GET /api/v1/auth/me`, `GET /api/v1/tenants/current`, `GET /api/v1/audit/events`, `POST /api/v1/audit/verify`.
- **Webhook Integrity:** `X-CyberSentinel-Signature: sha256=<hmac>` + `X-CyberSentinel-Timestamp` (±300 s replay window).
- **Problem Details (RFC 9457):** `{type, title, status, detail, instance, trace_id}`. Cross-tenant resource probes return `404 Not Found` (preventing enumeration) while writing a `SECURITY_DENY` audit record.
