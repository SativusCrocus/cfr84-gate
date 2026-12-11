"""SQLAlchemy 2.0 persistence layer for cfr84-gate.

Core statutory tables:
  1. circuits               - Baseline asset register & facility-locked leak-rate method (§ 84.106(l)(1))
  2. events_ledger          - Append-only service, test & audit ledger (§ 84.106(l)(2)-(12))
  3. compliance_clocks      - Active repair, verification, inspection & ALD deadlines

Production control-plane tables:
  4. tenant_webhook_bindings - Trusted server-side QBO realm / inbound email -> tenant_id + facility_id mapping
  5. tenant_oauth_tokens     - OAuth2 access & refresh tokens for automated QBO token rotation
  6. tenant_subscriptions    - $49/site/month Stripe subscription entitlements
"""

from __future__ import annotations

import os
from datetime import date, datetime, timezone
from typing import Any, Generator, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Circuit(Base):
    """Per-circuit baseline asset register and facility-locked calculation method."""

    __tablename__ = "circuits"

    circuit_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="default", index=True)
    facility_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    state_code: Mapped[str] = mapped_column(String(2), nullable=False)
    unit_identifier: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    model_number: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    serial_number: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    full_charge_lbs: Mapped[float] = mapped_column(Float, nullable=False)
    full_charge_method: Mapped[str] = mapped_column(String(32), nullable=False)
    full_charge_revisions_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    refrigerant: Mapped[str] = mapped_column(String(32), nullable=False)
    gwp_100: Mapped[float] = mapped_column(Float, nullable=False)
    gwp_20: Mapped[float] = mapped_column(Float, nullable=False)
    is_regulated_hfc: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_ods_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    install_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    method_locked: Mapped[str] = mapped_column(String(24), nullable=False, default="ROLLING_AVERAGE")
    needs_ipr_shutdown: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ald_status: Mapped[str] = mapped_column(String(32), nullable=False, default="NOT_REQUIRED")
    mothballed_at: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    events: Mapped[list["EventLedger"]] = relationship(back_populates="circuit")
    clocks: Mapped[list["ComplianceClock"]] = relationship(back_populates="circuit")

    __table_args__ = (
        Index("ix_circuits_tenant_facility_unit", "tenant_id", "facility_id", "unit_identifier"),
    )


class EventLedger(Base):
    """Append-only service, test, and compliance audit ledger."""

    __tablename__ = "events_ledger"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="default", index=True)
    facility_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    circuit_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("circuits.circuit_id"), nullable=True, index=True
    )
    source_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    r2_key: Mapped[str] = mapped_column(String(512), nullable=False)
    vendor_name: Mapped[str] = mapped_column(String(256), nullable=False)
    vendor_email: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    invoice_number: Mapped[str] = mapped_column(String(128), nullable=False)
    invoice_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    service_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False, default="COMMITTED", index=True)
    raw_unit_identifier: Mapped[str] = mapped_column(String(128), nullable=False)
    refrigerant_ashrae_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    lbs_added: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    lbs_recovered: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    lbs_purged_98pct: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    linked_seasonal_removal_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    technician_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    epa_608_cert: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    verification_method: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    verification_passed: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    leak_location_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    defects_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    calc_snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    baseline_token_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True, index=True)
    baseline_token_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    baseline_token_revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    baseline_token_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    circuit: Mapped[Optional["Circuit"]] = relationship(back_populates="events")

    __table_args__ = (
        Index("ix_events_tenant_facility", "tenant_id", "facility_id"),
    )


class ComplianceClock(Base):
    """Active repair, verification, periodic inspection, and ALD calibration deadlines."""

    __tablename__ = "compliance_clocks"

    clock_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="default", index=True)
    facility_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    circuit_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("circuits.circuit_id"), nullable=False, index=True
    )
    trigger_event_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("events_ledger.event_id"), nullable=False
    )
    clock_type: Mapped[str] = mapped_column(String(40), nullable=False)
    due_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    completion_token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    token_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    token_revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    token_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by_event_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("events_ledger.event_id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    circuit: Mapped["Circuit"] = relationship(back_populates="clocks")

    __table_args__ = (
        Index("ix_clocks_tenant_facility", "tenant_id", "facility_id"),
    )


class TenantWebhookBinding(Base):
    """Trusted server-side mapping from external webhook identity (QBO realmId / intake email) to tenant_id."""

    __tablename__ = "tenant_webhook_bindings"

    binding_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # QBO_REALM | INBOUND_EMAIL
    external_key: Mapped[str] = mapped_column(String(256), nullable=False)  # realmId or lowercase email
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    facility_id: Mapped[str] = mapped_column(String(64), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("provider", "external_key", name="uq_webhook_binding_provider_key"),
    )


class TenantOAuthToken(Base):
    """OAuth2 access & refresh token store for automated QuickBooks Online token rotation."""

    __tablename__ = "tenant_oauth_tokens"

    token_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="QBO")
    realm_id: Mapped[str] = mapped_column(String(64), nullable=False)
    access_token: Mapped[str] = mapped_column(Text, nullable=False)
    refresh_token: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "realm_id", name="uq_oauth_tenant_provider_realm"),
    )


class TenantSubscription(Base):
    """$49/site/month Stripe subscription entitlements per tenant."""

    __tablename__ = "tenant_subscriptions"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    stripe_customer_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    stripe_subscription_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, unique=True)
    plan_code: Mapped[str] = mapped_column(String(64), nullable=False, default="ap_gate_49_site_mo")
    unit_price_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=4900)
    site_quantity: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="TRIALING")
    current_period_end: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


def build_engine(database_url: Optional[str] = None):
    url = database_url or os.getenv("DATABASE_URL", "sqlite:///./cfr84_gate.db")
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, future=True, connect_args=connect_args)


def init_db(database_url: Optional[str] = None):
    engine = build_engine(database_url)
    Base.metadata.create_all(bind=engine)
    return engine


def create_session_factory(database_url: Optional[str] = None) -> sessionmaker[Session]:
    engine = init_db(database_url)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
