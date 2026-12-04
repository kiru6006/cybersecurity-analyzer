# CyberSentinel AI

**Enterprise Cybersecurity Intelligence, Accountability & Remediation Platform**  
`Signal → Classify → Evidence → Root Cause → Owner → Safest Fix → Human Approval → Verified Closure`

## Architecture & Specification Baseline
All 17 domain specifications, gap-closure matrices, threat model, and ADRs (`ADR-001..007`) live in [`docs/README.md`](docs/README.md).
Current implementation progress and the next sequential work item live in
[`docs/00-plan/IMPLEMENTATION-STATUS.md`](docs/00-plan/IMPLEMENTATION-STATUS.md).

- **Frontend (`frontend/`):** React 19, TypeScript (strict), Vite, Tailwind CSS, shadcn/ui primitives — role-scoped workspaces, URL-synced 9-axis category pivot bar, Finding 360° operational drawer, SoD human approval gate, SHA-256 audit verifier.
- **Backend (`backend/`):** Python FastAPI modular monolith (`core`, `tenancy`, `auth`, `rbac`, `audit`, `findings`) — OIDC/JWT claims, PostgreSQL Row-Level Security (`migrations/001_p1_foundation_rls.sql`), Separation of Duties (`BR-04`), Independent Verification Gate (`BR-02`), cryptographic SHA-256 audit hash chain.
- **Deploy (`deploy/`):** Docker Compose (`pgvector:pg16`, `redis:7`, `api`, `frontend`) & `.github/workflows/ci.yml`.

## Quickstart (Local Dev)

### 1. Backend API (`http://127.0.0.1:8000`)
```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest -v
.venv/bin/uvicorn app.main:app --reload --port 8000
```

### 2. Frontend Command Centre (`http://localhost:5173`)
```bash
cd frontend
npm install
npm run dev
```

## GitHub Pages

The frontend is published at <https://kiru6006.github.io/cybersecurity-analyzer/> by
`.github/workflows/pages.yml` whenever `main` is updated. The Pages build uses the
repository base path so its JavaScript and CSS assets resolve below
`/cybersecurity-analyzer/`.

GitHub Pages hosts the static frontend only. Run the FastAPI service separately for
live API data and configure its public URL as part of the production deployment.
