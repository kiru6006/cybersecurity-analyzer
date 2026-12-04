# Threat Model — CyberSentinel AI Platform (initial)

Status: PLAN · Owner: Sr Security Engineer · Method: STRIDE + OWASP LLM Top 10

## Trust boundaries
Internet ↔ Webhook ingest · Browser ↔ API · API ↔ DB/Graph · Agents ↔ LLM provider · Connectors ↔ customer systems (write-back).

## Top threats
| # | STRIDE / LLM | Threat | Mitigation |
|---|---|---|---|
| T1 | Spoofing | Forged webhook findings | HMAC signatures, source IP allowlist, replay window |
| T2 | Tampering | Evidence altered post-ingest | hash chain, WORM |
| T3 | Repudiation | Approver denies action | signed audit entries, step-up MFA |
| T4 | Info disclosure | Tenant A sees Tenant B | RLS + OPA + tests |
| T5 | DoS | Ingest flood | rate limits, back-pressure, DLQ |
| T6 | EoP | Analyst triggers destructive action | SoD + approval token |
| T7 | LLM01 Prompt injection | Malicious log text steers agent | data envelope, tool allowlist, no write tools |
| T8 | LLM02 Sensitive disclosure | PII to external model | redaction gateway |
| T9 | LLM06 Excessive agency | Agent executes containment | read-only by default |
| T10 | LLM09 Misinformation | Wrong root cause | citations + eval + human gate |

## To complete for DRAFT
DFDs per boundary · abuse cases · residual risk sign-off.
