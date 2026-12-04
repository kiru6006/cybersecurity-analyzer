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

## Later
Air-gapped bundle (offline images, local LLM, offline TI feeds), OT deployment profile.
