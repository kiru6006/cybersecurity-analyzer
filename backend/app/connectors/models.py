import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class ConnectorConfig(Base):
    __tablename__ = "connector_configs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    connector_key: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_category: Mapped[str] = mapped_column(String(48), nullable=False)
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, nullable=False)
    webhook_secret: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="HEALTHY")
    ingested_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deduped_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SyncError(Base):
    __tablename__ = "sync_errors"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"dlq-{uuid.uuid4().hex[:10]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    connector_key: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    error_reason: Mapped[str] = mapped_column(String(240), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AssetScanRecord(Base):
    __tablename__ = "asset_scan_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"asr-{uuid.uuid4().hex[:10]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    asset_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    connector_key: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
