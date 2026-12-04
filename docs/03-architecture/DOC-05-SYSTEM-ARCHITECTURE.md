# DOC-05 System Architecture

Status: DRAFT · Owner: Principal / Enterprise Architect · Trace: `4.md` §7, `cyber-spec.md` §7, §18, ADR-001..007

## 1. Layers
```mermaid
flowchart TD
  S["Sources: Wazuh, Trivy, Prowler, IdP, Git, CMDB"] --> C["Collectors: webhook, API pull, file import"]
  C --> B["Ingest bus (Redis Streams to Redpanda)"]
  B --> N["Normaliser (OCSF) + Dedup"]
  N --> E["Enrichment: KEV, EPSS, ATT&CK, owner lookup"]
  E --> G["Ownership-Evidence Graph"]
  G --> R["Risk Engine"]
  R --> A["AI Agents (LangGraph): triage, root cause, remediation"]
  A --> W["Workflow: RACI, SLA, approval gates"]
  W --> X["Action: tickets, Slack, PR, SOAR (approved only)"]
  X --> V["Verification: rescan, control test"]
  V --> G
  G --> UI["Role command centres (React)"]
```

## 2. Logical modules (modular monolith, Python/FastAPI)
tenancy · auth · assets · graph · connectors · normalize · enrich · findings · risk · ownership · workflow · remediation · verification · governance · evidence · ai_agents · audit · notifications · api

Rules: modules talk via service interfaces + domain events; no cross-module table access; each module extractable.

## 3. Tech stack (locked — ADR-001..007)
| Concern | Choice |
|---|---|
| Frontend | React 19, TS, Vite, Tailwind, shadcn/ui, TanStack Query/Table, ECharts, Cytoscape.js |
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic |
| Data | PostgreSQL 16 + pgvector + RLS; graph layer (Postgres → Neo4j); object store (MinIO/S3) |
| Jobs / bus | Celery + Redis; Redis Streams → Redpanda |
| AI | LangGraph, LLM gateway (Ollama + approved cloud model), Langfuse |
| Auth/Policy | Keycloak (OIDC), OPA |
| Observability | OpenTelemetry, Prometheus, Grafana |
| Deploy | Docker Compose → Helm/K8s; Terraform |

## 4. Data flow — hot vs cold
- **Hot:** webhook → bus → normalise → enrich → finding upsert → SSE push to UI (target < 60 s).
- **Cold:** raw payloads → object store (hash, immutable); nightly re-enrichment (KEV/EPSS refresh), metrics roll-ups.
- Guarantees: at-least-once delivery, idempotency key = `source + native_id + fingerprint`, DLQ per connector, back-pressure via consumer lag alerting.

## 5. Cross-cutting
Tenant context middleware → RLS · OPA authz · audit interceptor on every mutating call · evidence hashing (SHA-256 + chain) · PII redaction in LLM gateway · rate limits.

## 6. Locked ADRs & Sequence Flows
See `docs/03-architecture/adr/ADR-001..007.md`.

```mermaid
sequenceDiagram
  participant Src as Scanner/SIEM
  participant API as FastAPI Ingest
  participant Graph as Ownership Graph (PG RLS)
  participant AI as LangGraph Agent
  participant User as Accountable Owner
  Src->>API: Webhook / Scan JSON (HMAC)
  API->>Graph: Normalize OCSF + Resolve RACI + Score Risk
  API->>AI: Trigger Root-Cause + Remediation Plan
  AI->>Graph: Read-only path + evidence lookup
  AI-->>API: Cited Remediation Plan (PENDING_APPROVAL)
  User->>API: POST /approvals/{id}:decide (SoD verified + MFA)
  API->>Src: Execute write-back + Trigger Verification Rescan
```
