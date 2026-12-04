# DOC-14 Platform Security & Privacy

Status: PLAN · Owner: Sr Security Engineer · Source: `cyber-spec.md` §20, `4.md` §12, `cyber-brd.md` guardrails

## Controls
| Risk | Control |
|---|---|
| Unauthorised access | OIDC SSO (Keycloak), MFA, step-up for approvals, short-lived tokens |
| Cross-tenant leakage | tenant_id on every row + Postgres RLS + OPA + CI isolation tests |
| Privilege escalation | least privilege, SoD, admin cannot read findings by default |
| Prompt injection | untrusted-data envelope, tool allowlist, output schema validation, no auto-exec |
| Sensitive data to LLM | redaction gateway (PII, secrets, IPs optional), local model option, provider allowlist |
| AI hallucination | mandatory citations, confidence, human gate |
| Evidence tampering | SHA-256 hash chain, WORM storage |
| Compromised integrations | Vault-backed creds, scoped service accounts, HMAC webhooks, egress allowlist |
| Scanner misuse | target allowlist + scan authorisation records |
| Incorrect closure | independent verification gate |
| Abuse / cost | rate limits, per-tenant AI quotas |
| Supply chain (own code) | SBOM (Syft), Trivy, Semgrep, Gitleaks, Dependabot, signed images (cosign) in CI |

## Secure SDLC
Threat model per epic (THREAT-MODEL.md) · OWASP ASVS L2 checklist · LLM Top 10 checklist · pen test + AI red-team before pilot.

## Privacy
Data minimisation, residency pinning, retention policies, DSR erasure, encryption at rest (AES-256) and in transit (TLS 1.3).
