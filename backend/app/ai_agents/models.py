import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class ModelRegistryEntry(Base):
    __tablename__ = "model_registry"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    hosting_region: Mapped[str] = mapped_column(String(32), nullable=False, default="ap-south-1")
    dpdp_approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    prompt_version: Mapped[str] = mapped_column(String(32), nullable=False)
    allowed_tools_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="APPROVED")


class AgentInvestigationRun(Base):
    __tablename__ = "agent_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"air-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    model_id: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING_HUMAN_APPROVAL")

    # Guardrail telemetry (ADR-006 / 2.md G-02, G-11, G-14)
    pii_redacted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    injection_blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sanitized_log_preview: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Cited specialist agent outputs (BR-05)
    triage_verdict: Mapped[str] = mapped_column(Text, nullable=False)
    root_cause_narrative: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_draft: Mapped[str] = mapped_column(Text, nullable=False)
    matched_playbook_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.94)
    citations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    citation_valid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # FinOps cost & token telemetry (2.md G-14)
    token_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AnalystFeedback(Base):
    __tablename__ = "analyst_feedback"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"fbk-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    agent_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    analyst_id: Mapped[str] = mapped_column(String(64), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)  # TRUE_POSITIVE | FALSE_POSITIVE | NEEDS_TUNING
    recommendation_accepted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
