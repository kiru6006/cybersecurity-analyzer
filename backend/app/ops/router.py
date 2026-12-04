from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.audit.service import verify_audit_chain
from app.auth.security import get_current_principal
from app.core.config import settings
from app.core.db import get_db
from app.core.master_taxonomy import (
    COMMON_INTELLIGENCE_CAPABILITIES_L3,
    L1_MODULES_CATALOG,
    OPERATIONAL_PATTERNS_L4,
    SCOPE_METRICS,
    TOOL_REGISTRY_L5,
)
from app.core.taxonomy import RoleSlug
from app.findings.models import Finding
from app.governance.models import ControlDefinition
from app.rbac.policy import Principal, can_perform
from app.remediation.models import Playbook


def build_ops_and_taxonomy_router() -> APIRouter:
    router = APIRouter(tags=["taxonomy-engine-and-ops"])

    @router.get("/taxonomy/engine")
    def get_central_taxonomy_engine(
        q: str | None = None,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "audit:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied taxonomy engine")

        is_admin = principal.role == RoleSlug.PLATFORM_ADMIN
        finding_counts: Counter[str] = Counter()
        if not is_admin:
            for f in db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id)):
                if f.lifecycle_stage != "closed":
                    finding_counts[f.primary_domain] += 1

        pb_counts = Counter(
            pb.target_domain
            for pb in db.scalars(select(Playbook).where(Playbook.tenant_id == principal.tenant_id))
        )
        ctrl_counts = Counter(c.domain_category for c in db.scalars(select(ControlDefinition)))

        needle = (q or "").strip().lower()
        modules_out: list[dict] = []
        for mod in L1_MODULES_CATALOG:
            dom = mod["domain"]
            submods = mod["submodules"]
            if needle:
                haystack = f"{dom} {mod['label']} {' '.join(submods)}".lower()
                if needle not in haystack:
                    continue
            modules_out.append(
                {
                    "domain": dom,
                    "label": mod["label"],
                    "submodules": submods,
                    "open_findings_count": 0 if is_admin else finding_counts[dom],
                    "playbooks_count": pb_counts[dom],
                    "controls_count": ctrl_counts[dom],
                }
            )

        patterns_out = [
            p
            for p in OPERATIONAL_PATTERNS_L4
            if not needle
            or needle in f"{p['category']} {p['problem']} {p['detection']} {p['owner']} {p['solution']}".lower()
        ]
        tools_out = [t for t in TOOL_REGISTRY_L5 if not needle or needle in t.lower()]

        return {
            "scope_metrics": SCOPE_METRICS,
            "modules": modules_out,
            "capabilities_l3": COMMON_INTELLIGENCE_CAPABILITIES_L3,
            "operational_patterns_l4": patterns_out,
            "tools_l5": tools_out,
        }

    @router.get("/ops/status")
    def get_pilot_resilience_status(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "audit:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied ops status")

        db.execute(text("SELECT 1"))
        chain = verify_audit_chain(db, principal.tenant_id)
        return {
            "status": "HARDENED_PILOT_READY",
            "tenant_id": principal.tenant_id,
            "residency_region": settings.residency_region,
            "database_healthy": True,
            "audit_chain_valid": chain["valid"],
            "audit_blocks": chain["checked_count"],
            # 2.md G-04 / DOC-17: Finding 360 & approved playbooks continue in degraded mode if external AI offline
            "degraded_mode_ready": True,
            "nfr_targets": {
                "p95_read_ms_budget": 300,
                "rpo_minutes": 15,
                "rto_minutes": 60,
            },
        }

    return router
