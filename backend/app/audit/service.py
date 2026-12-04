import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, Integer, String, Text, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.core.db import Base

GENESIS_HASH = "0" * 64


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"aud-{uuid.uuid4().hex[:12]}")
    seq: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(48), nullable=False)
    action: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    detail_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_iso: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)


def compute_audit_hash(
    *,
    seq: int,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    detail_json: str,
    created_iso: str,
    prev_hash: str,
) -> str:
    canonical = "|".join(
        [
            str(seq),
            tenant_id,
            actor_id,
            actor_role,
            action,
            resource_type,
            resource_id,
            outcome,
            detail_json,
            created_iso,
            prev_hash,
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_event(
    db: Session,
    *,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str = "ALLOW",
    detail: dict[str, Any] | None = None,
) -> AuditEvent:
    last = db.scalar(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == tenant_id)
        .order_by(AuditEvent.seq.desc())
        .limit(1)
    )
    next_seq = 1 if last is None else last.seq + 1
    prev_hash = GENESIS_HASH if last is None else last.entry_hash
    now = datetime.now(UTC)
    created_iso = now.isoformat()
    detail_str = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"))
    entry_hash = compute_audit_hash(
        seq=next_seq,
        tenant_id=tenant_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        detail_json=detail_str,
        created_iso=created_iso,
        prev_hash=prev_hash,
    )
    record = AuditEvent(
        seq=next_seq,
        tenant_id=tenant_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        detail_json=detail_str,
        created_iso=created_iso,
        created_at=now,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def verify_audit_chain(db: Session, tenant_id: str) -> dict[str, Any]:
    events = list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.asc())
        )
    )
    expected_prev = GENESIS_HASH
    for idx, ev in enumerate(events, start=1):
        recomputed = compute_audit_hash(
            seq=ev.seq,
            tenant_id=ev.tenant_id,
            actor_id=ev.actor_id,
            actor_role=ev.actor_role,
            action=ev.action,
            resource_type=ev.resource_type,
            resource_id=ev.resource_id,
            outcome=ev.outcome,
            detail_json=ev.detail_json,
            created_iso=ev.created_iso,
            prev_hash=ev.prev_hash,
        )
        if ev.seq != idx or ev.prev_hash != expected_prev or ev.entry_hash != recomputed:
            return {
                "valid": False,
                "tenant_id": tenant_id,
                "checked_count": len(events),
                "head_hash": events[-1].entry_hash if events else GENESIS_HASH,
                "broken_at_seq": ev.seq,
            }
        expected_prev = ev.entry_hash
    return {
        "valid": True,
        "tenant_id": tenant_id,
        "checked_count": len(events),
        "head_hash": expected_prev,
        "broken_at_seq": None,
    }
