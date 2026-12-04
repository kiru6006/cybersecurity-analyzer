# DOC-17 Deployment & Operations

Status: DRAFT · Owner: Architect + SRE · Trace: `cyber-spec.md` §18, `2.md` G-04, G-17

## Environments
local (Docker Compose) → dev → staging → pilot. India region for residency.

## Compose services (PoC)
api, worker (Celery), frontend, postgres(+pgvector), redis, minio, keycloak, opa, ollama (opt.), langfuse, otel-collector, prometheus, grafana.

## CI/CD (GitHub Actions)
lint → typecheck → unit → contract → build → SBOM + Trivy + Semgrep + Gitleaks → image sign (cosign) → deploy (staging, manual gate to pilot).

## HA/DR (enterprise)
Multi-AZ K8s, Postgres HA (Patroni/managed) with PITR, object store replication; RPO/RTO per NFR-07; **degraded mode**: read-only Finding 360° + exported runbooks if AI/LLM unavailable.

## Operations
SLOs (API availability, ingest lag, SSE delay) · runbooks · backup restore drills quarterly · key rotation · on-call.

## P-8 evidence status

- Implemented locally: response security headers, protected-endpoint rate limiting,
  request duration evidence, audit-chain health and degraded-mode readiness via
  `/api/v1/ops/status`.
- Repeatable local pilot gates: `backend/scripts/run_pilot_evaluation.py`.
- Still required before pilot sign-off: multi-user/staging load, independent penetration
  testing, backup restore/failover drill, and measured RPO/RTO evidence.
- CI verification complete: Semgrep, Gitleaks, Trivy, SPDX SBOM and ZAP API baseline
  passed in [GitHub Actions run 47373548252](https://github.com/kiru6006/cybersecurity-analyzer/actions/runs/47373548252),
  with reports retained for 30 days.

## Later
Air-gapped bundle (offline images, local LLM, offline TI feeds), OT deployment profile.
