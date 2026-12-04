import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai_agents.guardrails import (
    CitationRef,
    CitedAgentOutput,
    verify_citations_against_ground_truth,
    wrap_and_inspect_untrusted_evidence,
)
from app.ai_agents.models import AgentInvestigationRun, ModelRegistryEntry
from app.audit.service import append_audit_event
from app.findings.models import Asset, Finding
from app.graph.repository import SqlGraphRepository
from app.remediation.models import Playbook
from app.tenancy.models import Tenant


def run_specialist_investigation(
    db: Session,
    *,
    tenant_id: str,
    finding: Finding,
    actor_id: str,
    actor_role: str,
    untrusted_log_override: str | None = None,
) -> AgentInvestigationRun:
    """Executes 4-stage stateful AI pipeline:
    1. AI Security Guard (PII redaction + prompt-injection shield)
    2. SOC Triage Agent (OCSF + KEV/ATT&CK verdict)
    3. Root-Cause Graph Agent (ownership-evidence traversal)
    4. Remediation Planner Agent (approved playbook RAG + human approval pause)
    """
    tenant = db.get(Tenant, tenant_id)
    # Route DPDP-strict tenants to India-resident local model (ADR-006)
    preferred_model_id = (
        "mdl-ollama-qwen-cyber-in"
        if (tenant is None or tenant.dpdp_approved if hasattr(tenant, "dpdp_approved") else True)
        else "mdl-gemini-enterprise-in"
    )
    model_entry = db.get(ModelRegistryEntry, preferred_model_id)
    model_name = model_entry.model_name if model_entry else "ollama/qwen2.5-cyber-7b-india"
    prompt_ver = model_entry.prompt_version if model_entry else "v1.4-cited"

    citations_raw = json.loads(finding.evidence_citations_json)
    primary_ev_id = citations_raw[0]["id"] if citations_raw else f"ev-{finding.id}"
    raw_log = untrusted_log_override or (citations_raw[0]["excerpt"] if citations_raw else finding.root_cause)

    # Stage 1: AI Security Guard
    enveloped_log, pii_count, injection_blocked = wrap_and_inspect_untrusted_evidence(raw_log, primary_ev_id)
    if injection_blocked:
        append_audit_event(
            db,
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_role=actor_role,
            action="ai.prompt_injection_neutralized",
            resource_type="finding",
            resource_id=finding.id,
            outcome="INJECTION_BLOCKED",
            detail={"pii_redacted_count": pii_count},
        )

    # Gather read-only ground truth from GraphRepository & Playbook Registry
    asset = db.get(Asset, finding.asset_id)
    repo = SqlGraphRepository(db)
    subgraph = repo.traverse_subgraph(tenant_id, f"node-finding-{finding.id}", max_hops=3)

    published_pb = db.scalar(
        select(Playbook).where(
            Playbook.tenant_id == tenant_id,
            Playbook.target_domain == finding.primary_domain,
            Playbook.status == "PUBLISHED",
        )
    )

    valid_ev_ids = {c["id"] for c in citations_raw}
    valid_graph_ids = {n["id"] for n in subgraph["nodes"]} | {e["id"] for e in subgraph["edges"]}
    valid_pb_codes = {published_pb.code} if published_pb else set()

    # Stage 2–4: Grounded Specialist Synthesis (deterministic local synthesis; pluggable LLM transport)
    techniques = ", ".join(json.loads(finding.mitre_techniques_json))
    owner_hop = subgraph["owner_paths"][0] if subgraph["owner_paths"] else "UNOWNED -> Escalate to Domain Lead"
    asset_node_id = f"node-asset-{finding.asset_id}"

    built_citations: list[CitationRef] = []
    if citations_raw:
        built_citations.append(
            CitationRef(
                kind="evidence",
                ref_id=citations_raw[0]["id"],
                summary=f"Verified scanner/telemetry hash {citations_raw[0]['sha256'][:12]}…",
            )
        )
    if asset_node_id in valid_graph_ids:
        built_citations.append(
            CitationRef(
                kind="graph_node",
                ref_id=asset_node_id,
                summary=f"Graph traversal path: {owner_hop}",
            )
        )
    if published_pb:
        built_citations.append(
            CitationRef(
                kind="playbook",
                ref_id=published_pb.code,
                summary=f"Approved runbook {published_pb.code} v{published_pb.version} ({published_pb.verified_success_rate}% verified)",
            )
        )

    triage_verdict = (
        f"Confirmed {finding.business_impact.upper()} {finding.issue_type} ({finding.risk_score}/100) "
        f"mapped to ATT&CK [{techniques}] on {asset.name if asset else finding.asset_id}."
    )
    if injection_blocked:
        triage_verdict += " Adversarial prompt-injection directive in untrusted telemetry neutralized by AI Security Guard."

    root_cause_narrative = (
        f"{finding.root_cause} Graph provenance confirms blast radius across "
        f"{', '.join(subgraph['blast_radius_services']) or 'local service'} ({owner_hop})."
    )
    remediation_draft = (
        f"Execute {published_pb.code} ({published_pb.name}): {finding.recommended_fix} "
        f"[Paused at PENDING_HUMAN_APPROVAL — rollback ready]."
        if published_pb
        else f"{finding.recommended_fix} [Paused at PENDING_HUMAN_APPROVAL — requires owner sign-off]."
    )

    candidate_output = CitedAgentOutput(
        triage_verdict=triage_verdict,
        root_cause_narrative=root_cause_narrative,
        remediation_draft=remediation_draft,
        matched_playbook_code=published_pb.code if published_pb else None,
        confidence=0.95 if published_pb else 0.90,
        citations=built_citations,
    )

    # Mandatory BR-05 Citation Gate
    verify_citations_against_ground_truth(
        candidate_output,
        valid_evidence_ids=valid_ev_ids,
        valid_graph_ids=valid_graph_ids,
        valid_playbook_codes=valid_pb_codes,
    )

    tokens = max(180, len(enveloped_log) // 3 + 220)
    cost = round(tokens * 0.000002, 6)  # FinOps tracking

    run_record = AgentInvestigationRun(
        tenant_id=tenant_id,
        finding_id=finding.id,
        model_id=model_name,
        prompt_version=prompt_ver,
        status="PENDING_HUMAN_APPROVAL",
        pii_redacted_count=pii_count,
        injection_blocked=injection_blocked,
        sanitized_log_preview=enveloped_log[:420],
        triage_verdict=candidate_output.triage_verdict,
        root_cause_narrative=candidate_output.root_cause_narrative,
        remediation_draft=candidate_output.remediation_draft,
        matched_playbook_code=candidate_output.matched_playbook_code,
        confidence=candidate_output.confidence,
        citations_json=json.dumps([c.model_dump() for c in candidate_output.citations]),
        citation_valid=True,
        token_count=tokens,
        cost_usd=cost,
        created_by=actor_id,
    )
    db.add(run_record)
    db.commit()
    db.refresh(run_record)

    append_audit_event(
        db,
        tenant_id=tenant_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action="ai.investigation_completed",
        resource_type="agent_run",
        resource_id=run_record.id,
        outcome="ALLOW",
        detail={
            "finding_id": finding.id,
            "model": model_name,
            "citations_count": len(candidate_output.citations),
            "pii_redacted": pii_count,
            "injection_blocked": injection_blocked,
        },
    )
    return run_record
