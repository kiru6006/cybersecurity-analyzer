import hashlib
import hmac
import json
import uuid
from collections import defaultdict
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event, verify_audit_chain
from app.auth.security import get_current_principal
from app.core.config import settings
from app.core.db import get_db
from app.core.taxonomy import LifecycleStage
from app.findings.models import Finding
from app.governance.models import (
    BreachNotificationClock,
    ControlDefinition,
    RiskAcceptance,
)
from app.rbac.policy import (
    Principal,
    can_perform,
    check_separation_of_duties,
)


class ExceptionDecisionRequest(BaseModel):
    decision: str = "APPROVED"  # APPROVED | REJECTED


class EvidencePackRequest(BaseModel):
    framework: str = "ALL"


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def build_governance_router() -> APIRouter:
    router = APIRouter(prefix="/governance", tags=["governance-and-compliance"])

    @router.get("/overview")
    def get_governance_overview(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="governance.overview",
                resource_type="governance",
                resource_id="*",
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied Governance & Compliance workspace"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied Governance workspace")

        controls = db.scalars(select(ControlDefinition).order_by(ControlDefinition.framework, ControlDefinition.control_code)).all()
        findings = db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id)).all()

        # Map open (neither closed nor accepted) findings to controls
        drifting_by_ctrl: dict[str, list[str]] = defaultdict(list)
        for f in findings:
            if f.lifecycle_stage in {LifecycleStage.CLOSED, LifecycleStage.ACCEPTED}:
                continue
            for code in json.loads(f.compliance_controls_json):
                drifting_by_ctrl[code].append(f.id)

        fw_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "compliant": 0, "drifting": 0})
        controls_out: list[dict] = []
        for c in controls:
            open_fids = drifting_by_ctrl.get(c.control_code, [])
            is_compliant = len(open_fids) == 0
            fw_stats[c.framework]["total"] += 1
            fw_stats[c.framework]["compliant" if is_compliant else "drifting"] += 1
            controls_out.append(
                {
                    "control_code": c.control_code,
                    "framework": c.framework,
                    "title": c.title,
                    "domain_category": c.domain_category,
                    "status": "COMPLIANT" if is_compliant else "DRIFTING",
                    "open_finding_ids": open_fids,
                }
            )

        frameworks_out = [
            {
                "framework": fw,
                "total_controls": st["total"],
                "compliant_controls": st["compliant"],
                "drifting_controls": st["drifting"],
                "posture_pct": round((st["compliant"] / st["total"]) * 100, 1) if st["total"] else 100.0,
            }
            for fw, st in fw_stats.items()
        ]

        exceptions = db.scalars(
            select(RiskAcceptance)
            .where(RiskAcceptance.tenant_id == principal.tenant_id)
            .order_by(RiskAcceptance.created_at.desc())
        ).all()
        clocks = db.scalars(
            select(BreachNotificationClock)
            .where(BreachNotificationClock.tenant_id == principal.tenant_id)
            .order_by(BreachNotificationClock.hours_remaining.asc())
        ).all()

        return {
            "tenant_id": principal.tenant_id,
            "frameworks": frameworks_out,
            "controls": controls_out,
            "exceptions": [
                {
                    "id": ex.id,
                    "finding_id": ex.finding_id,
                    "requester_id": ex.requester_id,
                    "approver_id": ex.approver_id,
                    "justification": ex.justification,
                    "compensating_controls": json.loads(ex.compensating_controls_json),
                    "duration_days": ex.duration_days,
                    "expires_iso": _as_utc(ex.expires_at).isoformat(),
                    "status": ex.status,
                }
                for ex in exceptions
            ],
            "breach_clocks": [
                {
                    "id": bc.id,
                    "finding_id": bc.finding_id,
                    "obligation_code": bc.obligation_code,
                    "authority_name": bc.authority_name,
                    "window_hours": bc.window_hours,
                    "hours_remaining": bc.hours_remaining,
                    "dsr_impacted_subjects": bc.dsr_impacted_subjects,
                    "status": bc.status,
                }
                for bc in clocks
            ],
        }

    @router.post("/exceptions/{exception_id}/decide")
    def decide_risk_exception(
        exception_id: str,
        req: ExceptionDecisionRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "exception:approve"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot approve risk exceptions")

        exc = db.get(RiskAcceptance, exception_id)
        if exc is None or exc.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Risk exception not found")

        sod_ok, sod_reason = check_separation_of_duties(principal, requester_id=exc.requester_id)
        if not sod_ok:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="exception.decide",
                resource_type="risk_acceptance",
                resource_id=exc.id,
                outcome="SOD_VIOLATION",
                detail={"requester_id": exc.requester_id},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=sod_reason)

        if req.decision not in {"APPROVED", "REJECTED"}:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid decision")

        exc.status = req.decision
        exc.approver_id = principal.user_id

        finding = db.get(Finding, exc.finding_id)
        if req.decision == "APPROVED" and finding is not None and finding.tenant_id == principal.tenant_id:
            finding.lifecycle_stage = LifecycleStage.ACCEPTED
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="exception.decided",
            resource_type="risk_acceptance",
            resource_id=exc.id,
            outcome="ALLOW",
            detail={"decision": req.decision, "finding_id": exc.finding_id},
        )
        return {"id": exc.id, "finding_id": exc.finding_id, "status": exc.status, "approver_id": exc.approver_id}

    @router.post("/exceptions/expiry-sweep")
    def run_exception_expiry_sweep(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied expiry sweep")

        now = datetime.now(UTC)
        approved = db.scalars(
            select(RiskAcceptance).where(
                RiskAcceptance.tenant_id == principal.tenant_id,
                RiskAcceptance.status == "APPROVED",
            )
        ).all()

        expired_ids: list[str] = []
        reopened_findings: list[str] = []
        for ex in approved:
            if _as_utc(ex.expires_at) <= now:
                ex.status = "EXPIRED"
                expired_ids.append(ex.id)
                finding = db.get(Finding, ex.finding_id)
                if finding is not None and finding.tenant_id == principal.tenant_id and finding.lifecycle_stage != LifecycleStage.CLOSED:
                    finding.lifecycle_stage = LifecycleStage.REOPENED
                    reopened_findings.append(finding.id)
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="governance.exception_expiry_sweep",
            resource_type="tenant",
            resource_id=principal.tenant_id,
            outcome="ALLOW",
            detail={"expired_exceptions": expired_ids, "reopened_findings": reopened_findings},
        )
        return {"expired_exceptions": expired_ids, "reopened_findings": reopened_findings}

    @router.post("/breach-clocks/{clock_id}/notify")
    def mark_regulator_notified(
        clock_id: str,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "exception:approve"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only CISO or GRC/DPO can sign off regulator notifications")

        clock = db.get(BreachNotificationClock, clock_id)
        if clock is None or clock.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Breach clock not found")

        clock.status = "NOTIFIED"
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="governance.regulator_notified",
            resource_type="breach_clock",
            resource_id=clock.id,
            outcome="ALLOW",
            detail={"obligation": clock.obligation_code, "authority": clock.authority_name},
        )
        return {"id": clock.id, "status": clock.status, "authority_name": clock.authority_name}

    @router.post("/evidence-pack")
    def export_signed_custody_pack(
        req: EvidencePackRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "audit:read") or not can_perform(principal, "findings:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied legal evidence pack export")

        chain_check = verify_audit_chain(db, principal.tenant_id)
        findings = db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id)).all()

        evidence_entries: list[dict] = []
        for f in findings:
            controls = json.loads(f.compliance_controls_json)
            if req.framework != "ALL" and not any(req.framework.lower() in c.lower() for c in controls):
                continue
            for ev in json.loads(f.evidence_citations_json):
                evidence_entries.append(
                    {
                        "finding_id": f.id,
                        "lifecycle_stage": f.lifecycle_stage,
                        "verified_rescan": f.verified_rescan,
                        "evidence_id": ev["id"],
                        "source": ev["source"],
                        "sha256": ev["sha256"],
                    }
                )

        generated_iso = datetime.now(UTC).isoformat()
        manifest_core = {
            "@context": "https://cybersentinel.example/schema/custody-manifest/v1",
            "manifest_id": f"pack-{uuid.uuid4().hex[:10]}",
            "tenant_id": principal.tenant_id,
            "framework_filter": req.framework,
            "generated_iso": generated_iso,
            "generated_by": principal.user_id,
            "audit_chain_valid": chain_check["valid"],
            "audit_checked_blocks": chain_check["checked_count"],
            "audit_head_hash": chain_check["head_hash"],
            "evidence_count": len(evidence_entries),
            "evidence_records": evidence_entries,
        }
        canonical = json.dumps(manifest_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        manifest_sha256 = hashlib.sha256(canonical).hexdigest()
        signature = hmac.new(settings.jwt_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="governance.evidence_pack_exported",
            resource_type="custody_manifest",
            resource_id=manifest_core["manifest_id"],
            outcome="ALLOW",
            detail={"manifest_sha256": manifest_sha256, "evidence_count": len(evidence_entries)},
        )

        return {
            **manifest_core,
            "manifest_sha256": manifest_sha256,
            "hmac_signature": f"hmac-sha256={signature}",
        }

    return router
