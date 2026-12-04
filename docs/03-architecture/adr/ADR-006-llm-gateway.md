# ADR-006: Governed LLM Gateway & Citation Contract

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Sr Security Engineer, Sr Python / AI Engineer

## Context
AI agents process untrusted logs and PII-adjacent metadata (`2.md` G-02, G-11; OWASP LLM01/02/06/09).

## Decision
Route all model invocations through an internal **LLM Gateway** that:
1. Redacts PII/secrets before external API calls; routes restricted tenants to local Ollama.
2. Wraps log/scanner text in `<untrusted_evidence>` delimiters with read-only tool allowlists.
3. Enforces Pydantic output validation requiring non-empty `citations[]` pointing to valid graph/evidence IDs.
4. Logs prompt hash, model, version, token cost, and latency to immutable audit + Langfuse.

## Revisit trigger
None; mandatory security control.
