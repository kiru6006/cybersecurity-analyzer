# ADR-005: Multi-Tenancy, RLS & Scoped Authorization

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Sr Security Engineer, Principal Architect, Sr Data Architect

## Context
Regulated enterprises and MSSPs require cryptographic/database-enforced tenant isolation, separation of duties (SoD), and role-scoped visibility (`2.md` G-01).

## Decision
1. Every tenant-scoped table carries `tenant_id UUID NOT NULL`.
2. Request middleware extracts `tenant_id` solely from verified JWT/OIDC claims (never path/body) and sets `SET LOCAL app.tenant_id` per DB transaction for **PostgreSQL Row-Level Security (RLS)**.
3. Authorization enforces RBAC + ABAC (role, category scope, ownership, SoD `requester_id != approver_id`).
4. Platform Admin role manages tenants/connectors without read access to security findings by default.
5. CI runs mandatory cross-tenant negative tests on every PR.

## Revisit trigger
Regulated customer contract mandating dedicated DB instance (supported via tenant connection router).
