# Open Decisions — need your confirmation

| ID | Decision | Options | Recommendation | Rationale |
|---|---|---|---|---|
| D-01 | Frontend framework | Angular (source docs) · **React 19 + TS + Tailwind + shadcn/ui** | **React 19** | Org default stack; `cyber-brd` §5 also React; rich graph libs (Cytoscape, React Flow) |
| D-02 | Graph store in PoC | Neo4j day 1 · Postgres (recursive CTE / Apache AGE) then Neo4j | **Postgres + AGE-compatible model, Neo4j from P-2 if traversal > 3 hops perf fails** | Fewer moving parts; graph abstraction layer keeps swap cheap |
| D-03 | Event/log store | OpenSearch · Postgres + TimescaleDB | **Postgres/Timescale in PoC**, OpenSearch at scale | PoC volume small; keep raw events in object store |
| D-04 | Event bus | Kafka/Redpanda · NATS · none | **Redis Streams in PoC → Redpanda** | At-least-once + idempotent consumers sufficient for PoC |
| D-05 | Workflow engine | Celery · Temporal | **Celery for jobs; Temporal deferred** | Approval gates via LangGraph interrupts + DB state |
| D-06 | LLM provider | Claude / OpenAI / Gemini / local Ollama | **Pluggable gateway; Ollama for sensitive, one approved cloud model** | DPDP + cost; per-tenant policy |
| D-07 | First vertical / demo | Synthetic banking enterprise | **Banking (10 apps, 500 assets, 1,000 identities)** | Matches all source docs; RBI/CERT-In/DPDP mapping |
| D-08 | Tenancy model | Shared DB + RLS · schema-per-tenant · DB-per-tenant | **Shared DB + Postgres RLS + tenant_id everywhere; DB-per-tenant option for regulated** | Simple, testable isolation |
| D-09 | Auth | Keycloak · Auth0 · Entra only | **Keycloak (OIDC) + OPA** | Self-hostable, air-gap capable |
| D-10 | Deployment target | Docker Compose → K8s · cloud (GCP/AWS) | **Compose for dev; K8s Helm later; cloud TBD** | Data-residency India region required |
| D-11 | Repo layout | Monorepo · split repos | **Monorepo** (`backend/`, `frontend/`, `docs/`) | Single PoC engineer |
| D-12 | NFR targets (PoC) | see DOC-02 §NFR | 500 events/s, 50k assets, 100 concurrent users, P95 API < 300 ms | To be confirmed |
| D-13 | Source file cleanup | keep `categories.md` + `3.md` duplicates | **Keep both, mark `3.md` canonical** | No destructive change without approval |

Reply with: `approve all` or per-ID overrides (e.g. `D-01 Angular`).
