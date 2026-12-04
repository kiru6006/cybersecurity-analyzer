# Risk Register

| ID | Risk | L | I | Mitigation | Owner |
|---|---|---|---|---|---|
| R-01 | Scope creep (20 domains, 60 screens) — never ships | H | H | Lock banking vertical + P0 list; 3 connectors only | PM/Architect |
| R-02 | Stale/missing ownership → wrong owner paged | H | H | Multi-source resolution + freshness SLA + "unowned" queue | Data Architect |
| R-03 | LLM hallucinated root cause | M | H | Citations mandatory, confidence field, human approval, eval set | AI lead |
| R-04 | Prompt injection via logs/scanner output | H | H | Untrusted-data envelope, tool allowlist, no auto-exec, red-team tests | Security Eng |
| R-05 | PII/data residency breach via LLM | M | H | Redaction gateway, local model for sensitive tenants, call audit | Security Eng |
| R-06 | Cross-tenant leakage | L | Critical | RLS + OPA + automated isolation tests in CI | Architect |
| R-07 | Alert fatigue | M | M | Correlation into incidents, FP rate KPI, feedback loop | Cyber expert |
| R-08 | Graph perf at scale | M | M | Graph abstraction, benchmark at P-2, Neo4j swap path | Data Architect |
| R-09 | Platform itself becomes high-value target | M | Critical | Threat model, pen test, vault creds, least privilege | Security Eng |
| R-10 | Single-engineer bandwidth | H | M | AI-assisted dev, strict 80/20, reuse OSS | PM |
| R-11 | OSS license/maintenance (AiSOC, Cartography, etc.) | M | M | License review before adoption (ADR per dependency) | Architect |
