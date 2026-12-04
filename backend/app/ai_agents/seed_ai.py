import json

from sqlalchemy.orm import Session

from app.ai_agents.guardrails import READ_ONLY_AGENT_TOOLS
from app.ai_agents.models import (
    AgentInvestigationRun,
    AnalystFeedback,
    ModelRegistryEntry,
)
from app.ai_agents.pipeline import run_specialist_investigation
from app.findings.models import Finding


def seed_ai_governance(db: Session) -> None:
    db.add_all(
        [
            ModelRegistryEntry(
                id="mdl-ollama-qwen-cyber-in",
                model_name="ollama/qwen2.5-cyber-7b-india",
                provider="Local Sovereign vLLM/Ollama",
                hosting_region="ap-south-1",
                dpdp_approved=True,
                prompt_version="v1.4-cited",
                allowed_tools_json=json.dumps(list(READ_ONLY_AGENT_TOOLS)),
                status="APPROVED",
            ),
            ModelRegistryEntry(
                id="mdl-gemini-enterprise-in",
                model_name="gemini-2.5-pro-enterprise-mumbai",
                provider="Vertex AI India Residency",
                hosting_region="ap-south-1",
                dpdp_approved=True,
                prompt_version="v1.4-cited",
                allowed_tools_json=json.dumps(list(READ_ONLY_AGENT_TOOLS)),
                status="APPROVED",
            ),
        ]
    )
    db.commit()

    hero_finding = db.get(Finding, "fnd-apex-001")
    if hero_finding is not None:
        run1 = run_specialist_investigation(
            db,
            tenant_id="tenant-apex-bank",
            finding=hero_finding,
            actor_id="usr-apex-soc",
            actor_role="soc_analyst",
        )
        db.add(
            AnalystFeedback(
                id="fbk-apex-001",
                tenant_id="tenant-apex-bank",
                finding_id="fnd-apex-001",
                agent_run_id=run1.id,
                analyst_id="usr-apex-soc",
                verdict="TRUE_POSITIVE",
                recommendation_accepted=True,
                reason="Root cause commit 94f2a1d and PB-CLOUD-001 rollback verified accurate.",
            )
        )

    # Seed isolated Deccan run to verify cross-tenant AI run isolation
    deccan_finding = db.get(Finding, "fnd-deccan-901")
    if deccan_finding is not None:
        db.add(
            AgentInvestigationRun(
                id="air-deccan-901",
                tenant_id="tenant-deccan-fin",
                finding_id="fnd-deccan-901",
                model_id="ollama/qwen2.5-cyber-7b-india",
                prompt_version="v1.4-cited",
                status="PENDING_HUMAN_APPROVAL",
                pii_redacted_count=0,
                injection_blocked=False,
                sanitized_log_preview="<untrusted_evidence>ssl_min_protocol_version=TLSv1.1</untrusted_evidence>",
                triage_verdict="Deccan isolated TLS drift.",
                root_cause_narrative="Legacy JDBC parameter.",
                remediation_draft="Enforce TLS 1.3.",
                confidence=0.95,
                citations_json=json.dumps([{"kind": "evidence", "ref_id": "ev-deccan-1", "summary": "PG config"}]),
                citation_valid=True,
                token_count=210,
                cost_usd=0.00042,
                created_by="usr-deccan-soc",
            )
        )
    db.commit()
