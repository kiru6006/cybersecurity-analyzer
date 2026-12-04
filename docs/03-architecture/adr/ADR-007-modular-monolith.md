# ADR-007: Python FastAPI Modular Monolith & Monorepo

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Principal Architect, Sr Python Engineer

## Context
Premature microservices fragment transactions across findings, ownership, and audit chains while slowing PoC delivery.

## Decision
Build backend as a **Python FastAPI modular monolith** inside a single monorepo (`backend/`, `frontend/`, `docs/`, `deploy/`). Enforce module boundaries (`tenancy`, `auth`, `assets`, `findings`, `graph`, `risk`, `ownership`, `remediation`, `verification`, `governance`, `audit`) via service interfaces; forbid cross-module ORM imports.

## Revisit trigger
Independent scaling requirement on connector workers or AI inference workers (extract worker processes first from same codebase).
