# ADR-002: Graph Store Abstraction (PostgreSQL First, Neo4j Ready)

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Sr Data Architect, Principal Architect

## Context
Ownership resolution and blast-radius queries traverse `User → Identity → Asset → Service → Owner`. Running Neo4j alongside PostgreSQL on day 1 increases operational overhead for PoC.

## Decision
Implement typed `GraphRepository` protocol backed by **PostgreSQL `nodes` and `edges` tables with recursive CTEs** in PoC, preserving property-graph semantics (`node_type`, `edge_type`, `evidence_id`, `confidence`). Add Neo4j adapter when benchmark trigger fires.

## Consequences
- (+) Single transactional store with `tenant_id` RLS in P-1/P-2; zero dual-write drift.
- (−) Variable-length path queries beyond 5 hops slower than native index-free adjacency.

## Revisit trigger
P95 4-hop blast-radius traversal > 200 ms at 50k nodes / 500k edges.
