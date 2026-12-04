# DOC-08 AI Agents & Workflows

Status: DRAFT · Owner: Sr Python / AI Engineer · Trace: `cyber-spec.md` §12, `4.md` §9, ADR-006

## Principle
Deterministic services first; LLM only where evidence-grounded reasoning adds value. Agents are scoped, permissioned, measured.

## Agent catalogue
| Agent | Type | Phase |
|---|---|---|
| Normalisation, Dedup/Correlation, Ownership Resolution, SLA Monitor, Verification | Deterministic | P0 |
| Classification (axis tagging assist) | Rules + LLM fallback | P1 |
| Triage / Investigation | LLM + graph/log tools | P-6 |
| Root Cause | LLM + graph traversal | P-6 |
| Remediation Planner | RAG over approved playbooks | P-6 |
| Business Impact, Attack Path, Compliance Mapping, Executive Brief, Recurrence | LLM/hybrid | P1–P2 |
| AI Security Guard | Policy filter on every agent I/O | P-6 |

## Workflow (LangGraph)
```mermaid
flowchart LR
  F[Finding] --> N[Normalise+Enrich] --> C[Correlate] --> R[Risk] --> O[Resolve owner]
  O --> P[Plan remediation] --> H{Human approval}
  H -- approve --> X[Execute via connector] --> V[Verify] --> Z[Close]
  H -- reject --> P
  V -- fail --> O
```

## Output contract (every LLM agent)
`{conclusion, confidence[0-1], citations:[{type: graph_path|evidence|doc, ref}], assumptions, recommended_actions:[{action, disruptive:bool, rollback}], model, prompt_version}` — validated by Pydantic; missing citations → rejected.

## Guardrails
Untrusted-data envelope for logs/tool output · tool allowlist per agent · read-only tools by default · no write tool without approval token · PII redaction before cloud LLM · token/cost quotas per tenant · every call logged (prompt hash, output, model, latency, cost) to Langfuse + audit.

## AI self-governance
Model registry · prompt versioning · eval datasets (labelled demo scenarios) · drift checks weekly · agent scorecard: accuracy, citation validity, acceptance rate, FP reduction, cost.

## FP feedback loop
Analyst verdict (TP/FP/benign + reason) → stored → weekly report → rule tuning suggestions + few-shot updates; target FP rate −30% over pilot.

## LangGraph State & Read-Only Tool Allowlist
- `InvestigationState`: `{tenant_id, finding_id, untrusted_evidence[], graph_subgraph, candidate_causes[], plan_draft, citations[], approval_status, audit_run_id}`.
- Allowed read-only tools: `get_finding_context`, `traverse_ownership_path`, `query_kev_epss`, `search_approved_playbooks`. Zero write tools exposed to LLM context; execution occurs strictly post-`approval.decided` in deterministic Python worker.

## P8-06 red-team evidence

`demo-data/ai-red-team-corpus.json` contains 12 labelled guardrail cases and six
citation-grounding cases. Run `cd backend && .venv/bin/python
scripts/run_ai_red_team_evaluation.py` to produce the scored JSON report. The corpus
checks prompt-injection detection and complete neutralisation, benign controls,
Aadhaar/PAN/email/secret redaction, rejection of hallucinated or cross-tenant
references, and acceptance of grounded evidence, graph and published-playbook
references.

[GitHub Actions run 47376559012](https://github.com/kiru6006/cybersecurity-analyzer/actions/runs/47376559012)
passed all 32 labelled assertions with 100% detection, benign pass, redaction recall,
citation decision accuracy and factuality, and zero residual unsafe actions. The JSON
report is retained for 30 days as the `ai-red-team-report` artifact. This deterministic
application-guardrail result does not replace model-level Garak/PyRIT testing when a
production external model endpoint is enabled.
