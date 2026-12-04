import json

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai_agents.models import (
    AgentInvestigationRun,
    AnalystFeedback,
    ModelRegistryEntry,
)
from app.ai_agents.pipeline import run_specialist_investigation
from app.audit.service import append_audit_event
from app.auth.security import get_current_principal
from app.core.db import get_db
from app.core.taxonomy import RoleSlug
from app.findings.models import Finding
from app.rbac.policy import Principal, can_perform, can_view_finding


class StartInvestigationRequest(BaseModel):
    finding_id: str
    untrusted_log_override: str | None = None


class FeedbackRequest(BaseModel):
    finding_id: str
    agent_run_id: str | None = None
    verdict: str  # TRUE_POSITIVE | FALSE_POSITIVE | NEEDS_TUNING
    recommendation_accepted: bool = True
    reason: str


def _serialize_run(r: AgentInvestigationRun, *, redact_narrative: bool = False) -> dict:
    return {
        "id": r.id,
        "finding_id": r.finding_id,
        "model_id": r.model_id,
        "prompt_version": r.prompt_version,
        "status": r.status,
        "pii_redacted_count": r.pii_redacted_count,
        "injection_blocked": r.injection_blocked,
        "sanitized_log_preview": "[REDACTED_FOR_PLATFORM_ADMIN]" if redact_narrative else r.sanitized_log_preview,
        "triage_verdict": "[REDACTED_FOR_PLATFORM_ADMIN]" if redact_narrative else r.triage_verdict,
        "root_cause_narrative": "[REDACTED_FOR_PLATFORM_ADMIN]" if redact_narrative else r.root_cause_narrative,
        "remediation_draft": "[REDACTED_FOR_PLATFORM_ADMIN]" if redact_narrative else r.remediation_draft,
        "matched_playbook_code": r.matched_playbook_code,
        "confidence": r.confidence,
        "citations": [] if redact_narrative else json.loads(r.citations_json),
        "citation_valid": r.citation_valid,
        "token_count": r.token_count,
        "cost_usd": r.cost_usd,
        "created_by": r.created_by,
        "created_iso": r.created_at.isoformat(),
    }


def build_ai_router() -> APIRouter:
    router = APIRouter(prefix="/ai", tags=["ai-agents-and-governance"])

    @router.post("/investigations")
    def start_investigation(
        req: StartInvestigationRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied AI investigation")

        finding = db.get(Finding, req.finding_id)
        if finding is None or finding.tenant_id != principal.tenant_id:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="ai.investigate",
                resource_type="finding",
                resource_id=req.finding_id,
                outcome="SECURITY_DENY" if finding is not None else "NOT_FOUND",
                detail={"cross_tenant_blocked": finding is not None},
            )
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        if not can_view_finding(
            principal,
            resource_tenant_id=finding.tenant_id,
            primary_domain=finding.primary_domain,
            owner_team_id=finding.owner_team_id,
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Finding outside role category scope")

        run = run_specialist_investigation(
            db,
            tenant_id=principal.tenant_id,
            finding=finding,
            actor_id=principal.user_id,
            actor_role=principal.role,
            untrusted_log_override=req.untrusted_log_override,
        )
        return _serialize_run(run)

    @router.get("/findings/{finding_id}/runs")
    def list_finding_agent_runs(
        finding_id: str,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> list[dict]:
        if not can_perform(principal, "findings:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied AI investigation runs")
        finding = db.get(Finding, finding_id)
        if finding is None or finding.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        rows = db.scalars(
            select(AgentInvestigationRun)
            .where(
                AgentInvestigationRun.tenant_id == principal.tenant_id,
                AgentInvestigationRun.finding_id == finding_id,
            )
            .order_by(AgentInvestigationRun.created_at.desc())
        ).all()
        return [_serialize_run(r) for r in rows]

    @router.post("/feedback")
    def submit_analyst_feedback(
        req: FeedbackRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:triage") and not can_perform(principal, "approval:decide"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot submit triage feedback")

        if req.verdict not in {"TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_TUNING"}:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid verdict")

        finding = db.get(Finding, req.finding_id)
        if finding is None or finding.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        fb = AnalystFeedback(
            tenant_id=principal.tenant_id,
            finding_id=finding.id,
            agent_run_id=req.agent_run_id,
            analyst_id=principal.user_id,
            verdict=req.verdict,
            recommendation_accepted=req.recommendation_accepted,
            reason=req.reason,
        )
        db.add(fb)
        db.commit()
        db.refresh(fb)

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="ai.feedback_recorded",
            resource_type="analyst_feedback",
            resource_id=fb.id,
            outcome="ALLOW",
            detail={"finding_id": finding.id, "verdict": req.verdict, "accepted": req.recommendation_accepted},
        )
        return {
            "id": fb.id,
            "finding_id": fb.finding_id,
            "verdict": fb.verdict,
            "recommendation_accepted": fb.recommendation_accepted,
            "reason": fb.reason,
        }

    @router.get("/governance")
    def get_ai_governance_scorecard(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "audit:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied AI governance view")

        is_admin = principal.role == RoleSlug.PLATFORM_ADMIN
        models = db.scalars(select(ModelRegistryEntry).order_by(ModelRegistryEntry.id.asc())).all()
        runs = db.scalars(
            select(AgentInvestigationRun)
            .where(AgentInvestigationRun.tenant_id == principal.tenant_id)
            .order_by(AgentInvestigationRun.created_at.desc())
        ).all()
        feedbacks = db.scalars(
            select(AnalystFeedback)
            .where(AnalystFeedback.tenant_id == principal.tenant_id)
            .order_by(AnalystFeedback.created_at.desc())
        ).all()

        total_runs = len(runs)
        valid_cits = sum(1 for r in runs if r.citation_valid)
        total_fb = len(feedbacks)
        accepted_fb = sum(1 for f in feedbacks if f.recommendation_accepted)
        fp_fb = sum(1 for f in feedbacks if f.verdict == "FALSE_POSITIVE")

        return {
            "tenant_id": principal.tenant_id,
            "scorecard": {
                "total_runs": total_runs,
                "citation_validity_pct": round((valid_cits / total_runs) * 100, 1) if total_runs else 100.0,
                "recommendation_acceptance_pct": round((accepted_fb / total_fb) * 100, 1) if total_fb else 100.0,
                "false_positive_rate_pct": round((fp_fb / total_fb) * 100, 1) if total_fb else 0.0,
                "injections_blocked_count": sum(1 for r in runs if r.injection_blocked),
                "pii_redactions_total": sum(r.pii_redacted_count for r in runs),
                "total_tokens": sum(r.token_count for r in runs),
                "total_cost_usd": round(sum(r.cost_usd for r in runs), 6),
            },
            "models": [
                {
                    "id": m.id,
                    "model_name": m.model_name,
                    "provider": m.provider,
                    "hosting_region": m.hosting_region,
                    "dpdp_approved": m.dpdp_approved,
                    "prompt_version": m.prompt_version,
                    "allowed_tools": json.loads(m.allowed_tools_json),
                    "status": m.status,
                }
                for m in models
            ],
            "recent_runs": [_serialize_run(r, redact_narrative=is_admin) for r in runs[:15]],
            "feedback_loop": [
                {
                    "id": f.id,
                    "finding_id": f.finding_id,
                    "analyst_id": f.analyst_id,
                    "verdict": f.verdict,
                    "recommendation_accepted": f.recommendation_accepted,
                    "reason": "[REDACTED_FOR_PLATFORM_ADMIN]" if is_admin else f.reason,
                }
                for f in feedbacks[:15]
            ],
        }

    return router
