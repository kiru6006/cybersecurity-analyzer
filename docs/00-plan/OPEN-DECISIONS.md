# Architecture Decisions — APPROVED

Status: **APPROVED** (2026-12-04) · Baseline locked for Phase 0 & Phase 1 execution.

| ID | Decision | Locked Choice | ADR |
|---|---|---|---|
| D-01 | Frontend framework | **React 19 + TypeScript + Vite + Tailwind CSS + shadcn/ui** | [ADR-001](../03-architecture/adr/ADR-001-frontend-react19.md) |
| D-02 | Graph store (PoC) | **PostgreSQL adjacency/recursive CTE behind `GraphRepository` → Neo4j on perf trigger** | [ADR-002](../03-architecture/adr/ADR-002-graph-store.md) |
| D-03 | Event/log store | **PostgreSQL + S3/MinIO immutable raw payloads (PoC) → OpenSearch at scale** | [ADR-003](../03-architecture/adr/ADR-003-event-store.md) |
| D-04 | Event bus | **Redis Streams (at-least-once + idempotent consumers) → Redpanda** | [ADR-004](../03-architecture/adr/ADR-004-event-bus.md) |
| D-05 | Workflow engine | **Celery + LangGraph interrupts + DB approval state** | [ADR-007](../03-architecture/adr/ADR-007-modular-monolith.md) |
| D-06 | LLM provider | **Pluggable LLM Gateway (PII redaction + Ollama local + approved cloud model)** | [ADR-006](../03-architecture/adr/ADR-006-llm-gateway.md) |
| D-07 | First vertical / demo | **Synthetic Banking Enterprise (5 BUs, 10 apps, 500 assets, 1,000 identities)** | DOC-16 |
| D-08 | Tenancy model | **Shared PostgreSQL + `tenant_id` + Row-Level Security (RLS) + DB-per-tenant option** | [ADR-005](../03-architecture/adr/ADR-005-tenancy-isolation.md) |
| D-09 | Auth & Policy | **OIDC / JWT (Keycloak-compatible) + RBAC/ABAC policy engine (OPA-compatible)** | [ADR-005](../03-architecture/adr/ADR-005-tenancy-isolation.md) |
| D-10 | Deployment target | **Docker Compose (local/dev) → Kubernetes Helm (India residency region)** | DOC-17 |
| D-11 | Repo layout | **Monorepo (`backend/`, `frontend/`, `docs/`, `deploy/`)** | [ADR-007](../03-architecture/adr/ADR-007-modular-monolith.md) |
| D-12 | NFR targets (PoC) | **500 eps, 50k assets, 100 concurrent users, P95 read < 300 ms, triage < 60 s** | DOC-02 |
| D-13 | Source file cleanup | **Retain root input `.md` files read-only; `3.md` canonical for category framework** | README |
