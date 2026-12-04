import hashlib
import hmac
import json
import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.auth.security import get_current_principal
from app.connectors.models import AssetScanRecord, ConnectorConfig, SyncError
from app.connectors.service import ingest_connector_event
from app.core.db import current_tenant_ctx, get_db
from app.core.taxonomy import RoleSlug
from app.findings.models import Asset
from app.rbac.policy import Principal, can_perform

WEBHOOK_REPLAY_WINDOW_SECONDS = 300


def compute_webhook_signature(secret: str, timestamp: str, raw_body: bytes) -> str:
    msg = timestamp.encode("utf-8") + b"." + raw_body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def build_connectors_router() -> APIRouter:
    router = APIRouter(tags=["connectors"])

    @router.get("/connectors/centre")
    def get_scan_intelligence_centre(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "connectors:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied Scan Intelligence Centre")

        connectors = db.scalars(
            select(ConnectorConfig)
            .where(ConnectorConfig.tenant_id == principal.tenant_id)
            .order_by(ConnectorConfig.connector_key.asc())
        ).all()
        assets = db.scalars(select(Asset).where(Asset.tenant_id == principal.tenant_id)).all()
        scanned_ids = set(
            db.scalars(select(AssetScanRecord.asset_id).where(AssetScanRecord.tenant_id == principal.tenant_id)).all()
        )
        dlq_rows = db.scalars(
            select(SyncError)
            .where(SyncError.tenant_id == principal.tenant_id)
            .order_by(SyncError.created_at.desc())
            .limit(20)
        ).all()

        total_assets = len(assets)
        covered_count = sum(1 for a in assets if a.id in scanned_ids)
        coverage_pct = round((covered_count / total_assets) * 100, 1) if total_assets else 100.0

        # Redact asset metadata & raw payload excerpts for Platform Admin (DOC-04 least privilege)
        is_admin = principal.role == RoleSlug.PLATFORM_ADMIN
        blind_spots = (
            []
            if is_admin
            else [
                {
                    "asset_id": a.id,
                    "name": a.name,
                    "business_service": a.business_service,
                    "environment": a.environment,
                    "owner_team_id": a.owner_team_id,
                }
                for a in assets
                if a.id not in scanned_ids
            ]
        )

        return {
            "tenant_id": principal.tenant_id,
            "total_eligible_assets": total_assets,
            "scanned_assets_count": covered_count,
            "unscanned_blind_spots_count": total_assets - covered_count,
            "scan_coverage_pct": coverage_pct,
            "connectors": [
                {
                    "id": c.id,
                    "connector_key": c.connector_key,
                    "display_name": c.display_name,
                    "mode": c.mode,
                    "scan_category": c.scan_category,
                    "ocsf_class_uid": c.ocsf_class_uid,
                    "status": c.status,
                    "ingested_total": c.ingested_total,
                    "deduped_total": c.deduped_total,
                    "error_total": c.error_total,
                    "last_sync_iso": c.last_sync_at.isoformat() if c.last_sync_at else None,
                }
                for c in connectors
            ],
            "blind_spot_assets": blind_spots,
            "dlq_errors": [
                {
                    "id": e.id,
                    "connector_key": e.connector_key,
                    "error_reason": e.error_reason,
                    "payload_sha256": e.payload_sha256,
                    "raw_excerpt": "[REDACTED_FOR_PLATFORM_ADMIN]" if is_admin else e.raw_excerpt,
                    "created_iso": e.created_at.isoformat(),
                }
                for e in dlq_rows
            ],
        }

    @router.post("/ingest/{connector_key}")
    def ingest_authenticated_scan(
        connector_key: str,
        payload: dict[str, Any],
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ):
        if not can_perform(principal, "connectors:ingest"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot ingest scanner findings")
        outcome = ingest_connector_event(
            db,
            tenant_id=principal.tenant_id,
            connector_key=connector_key,
            payload=payload,
            actor_id=principal.user_id,
            actor_role=principal.role,
        )
        if outcome["status"] == "dlq":
            return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=outcome)
        return outcome

    @router.post("/ingest/webhook/{tenant_id}/{connector_key}")
    async def ingest_signed_webhook(
        tenant_id: str,
        connector_key: str,
        request: Request,
        x_cybersentinel_signature: str | None = Header(default=None),
        x_cybersentinel_timestamp: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ):
        current_tenant_ctx.set(tenant_id)
        cfg = db.scalar(
            select(ConnectorConfig).where(
                ConnectorConfig.tenant_id == tenant_id,
                ConnectorConfig.connector_key == connector_key,
            )
        )
        if cfg is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not registered for tenant")

        raw_body = await request.body()
        if not x_cybersentinel_signature or not x_cybersentinel_timestamp:
            append_audit_event(
                db,
                tenant_id=tenant_id,
                actor_id=f"webhook:{connector_key}",
                actor_role="webhook",
                action="ingest.webhook_verify",
                resource_type="connector",
                resource_id=cfg.id,
                outcome="SECURITY_DENY",
                detail={"reason": "Missing HMAC signature or timestamp header"},
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing webhook signature headers")

        try:
            ts_int = int(x_cybersentinel_timestamp)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid timestamp header") from exc

        if abs(int(time.time()) - ts_int) > WEBHOOK_REPLAY_WINDOW_SECONDS:
            append_audit_event(
                db,
                tenant_id=tenant_id,
                actor_id=f"webhook:{connector_key}",
                actor_role="webhook",
                action="ingest.webhook_verify",
                resource_type="connector",
                resource_id=cfg.id,
                outcome="SECURITY_DENY",
                detail={"reason": "Webhook timestamp outside 300s replay window"},
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Webhook timestamp expired")

        expected_sig = compute_webhook_signature(cfg.webhook_secret, x_cybersentinel_timestamp, raw_body)
        if not hmac.compare_digest(expected_sig, x_cybersentinel_signature):
            append_audit_event(
                db,
                tenant_id=tenant_id,
                actor_id=f"webhook:{connector_key}",
                actor_role="webhook",
                action="ingest.webhook_verify",
                resource_type="connector",
                resource_id=cfg.id,
                outcome="SECURITY_DENY",
                detail={"reason": "HMAC signature mismatch"},
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook HMAC signature")

        payload = json.loads(raw_body.decode("utf-8"))
        outcome = ingest_connector_event(
            db,
            tenant_id=tenant_id,
            connector_key=connector_key,
            payload=payload,
            actor_id=f"webhook:{connector_key}",
            actor_role="connector",
        )
        if outcome["status"] == "dlq":
            return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=outcome)
        return outcome

    return router
