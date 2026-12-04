# ADR-003: Event & Evidence Storage Tiering

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Sr Data Architect, Sr Security Engineer

## Context
Normalized OCSF findings need relational joins with ownership and SLAs, while raw scanner/SIEM logs require legal-grade immutability.

## Decision
Store normalized findings, occurrences, and audit hash chains in **PostgreSQL**; store raw payloads content-addressed (`sha256`) in **S3/MinIO object storage** with custody ledger. Defer OpenSearch until sustained event search exceeds PoC target.

## Revisit trigger
Sustained ingest > 5,000 events/s or full-text log search > 1 TB hot window.
