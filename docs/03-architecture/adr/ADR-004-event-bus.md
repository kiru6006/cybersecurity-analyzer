# ADR-004: Ingest Event Bus (Redis Streams to Redpanda)

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Principal Architect, Sr Python Engineer

## Context
Connectors require buffered, asynchronous ingestion with consumer groups, retry, and dead-letter queues.

## Decision
Use **Redis Streams** behind an `EventBus` interface in PoC with consumer groups, idempotency key `sha256(tenant_id:source:native_id:fingerprint)`, and per-connector DLQ stream. Swap adapter to Redpanda for multi-node high-throughput deployments.

## Revisit trigger
Sustained ingest > 2,000 events/s or multi-region log replay requirement.
