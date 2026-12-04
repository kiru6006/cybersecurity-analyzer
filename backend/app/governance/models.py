import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class ControlDefinition(Base):
    __tablename__ = "control_definitions"

    control_code: Mapped[str] = mapped_column(String(64), primary_key=True)
    framework: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    domain_category: Mapped[str] = mapped_column(String(48), nullable=False)


class RiskAcceptance(Base):
    __tablename__ = "risk_acceptances"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"exc-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    requester_id: Mapped[str] = mapped_column(String(64), nullable=False)
    approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    compensating_controls_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    duration_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING")  # PENDING | APPROVED | EXPIRED | REJECTED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BreachNotificationClock(Base):
    __tablename__ = "breach_clocks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"brc-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    obligation_code: Mapped[str] = mapped_column(String(64), nullable=False)
    authority_name: Mapped[str] = mapped_column(String(120), nullable=False)
    window_hours: Mapped[int] = mapped_column(Integer, nullable=False)
    hours_remaining: Mapped[float] = mapped_column(Float, nullable=False)
    dsr_impacted_subjects: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="TICKING")  # TICKING | NOTIFIED | CLOSED
