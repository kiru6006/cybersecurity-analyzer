import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import AuditEvent, verify_audit_chain
from app.auth.security import get_current_principal
from app.core.db import get_db
from app.rbac.policy import Principal, can_perform


def build_audit_router() -> APIRouter:
    router = APIRouter(prefix="/audit", tags=["audit"])

    @router.get("/events")
    def list_audit_events(
        limit: int = 50,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> list[dict]:
        if not can_perform(principal, "audit:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Audit read not permitted")
        rows = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == principal.tenant_id)
            .order_by(AuditEvent.seq.desc())
            .limit(min(limit, 200))
        ).all()
        return [
            {
                "id": r.id,
                "seq": r.seq,
                "tenant_id": r.tenant_id,
                "actor_id": r.actor_id,
                "actor_role": r.actor_role,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "outcome": r.outcome,
                "detail": json.loads(r.detail_json),
                "created_iso": r.created_iso,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
            }
            for r in rows
        ]

    @router.post("/verify")
    def verify_chain(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "audit:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Audit verify not permitted")
        return verify_audit_chain(db, principal.tenant_id)

    return router
