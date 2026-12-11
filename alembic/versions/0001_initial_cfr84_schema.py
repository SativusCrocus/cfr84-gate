"""Initial cfr84-gate v2.1 schema (circuits, events_ledger, compliance_clocks, webhook bindings, OAuth tokens, subscriptions).

Revision ID: 0001_initial_cfr84_schema
Revises: None
Create Date: 2026-12-11 08:45:00
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_cfr84_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "circuits",
        sa.Column("circuit_id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default"),
        sa.Column("facility_id", sa.String(length=64), nullable=False),
        sa.Column("state_code", sa.String(length=2), nullable=False),
        sa.Column("unit_identifier", sa.String(length=128), nullable=False),
        sa.Column("model_number", sa.String(length=128), nullable=True),
        sa.Column("serial_number", sa.String(length=128), nullable=True),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("full_charge_lbs", sa.Float(), nullable=False),
        sa.Column("full_charge_method", sa.String(length=32), nullable=False),
        sa.Column("full_charge_revisions_json", sa.JSON(), nullable=False),
        sa.Column("refrigerant", sa.String(length=32), nullable=False),
        sa.Column("gwp_100", sa.Float(), nullable=False),
        sa.Column("gwp_20", sa.Float(), nullable=False),
        sa.Column("is_regulated_hfc", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_ods_only", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("install_date", sa.Date(), nullable=True),
        sa.Column("method_locked", sa.String(length=24), nullable=False, server_default="ROLLING_AVERAGE"),
        sa.Column("needs_ipr_shutdown", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("ald_status", sa.String(length=32), nullable=False, server_default="NOT_REQUIRED"),
        sa.Column("mothballed_at", sa.Date(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_circuits_tenant_id", "circuits", ["tenant_id"])
    op.create_index("ix_circuits_facility_id", "circuits", ["facility_id"])
    op.create_index("ix_circuits_unit_identifier", "circuits", ["unit_identifier"])
    op.create_index("ix_circuits_serial_number", "circuits", ["serial_number"])
    op.create_index(
        "ix_circuits_tenant_facility_unit",
        "circuits",
        ["tenant_id", "facility_id", "unit_identifier"],
    )

    op.create_table(
        "events_ledger",
        sa.Column("event_id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default"),
        sa.Column("facility_id", sa.String(length=64), nullable=False),
        sa.Column("circuit_id", sa.String(length=64), sa.ForeignKey("circuits.circuit_id"), nullable=True),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("r2_key", sa.String(length=512), nullable=False),
        sa.Column("vendor_name", sa.String(length=256), nullable=False),
        sa.Column("vendor_email", sa.String(length=256), nullable=True),
        sa.Column("invoice_number", sa.String(length=128), nullable=False),
        sa.Column("invoice_date", sa.Date(), nullable=True),
        sa.Column("service_date", sa.Date(), nullable=True),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=40), nullable=False, server_default="COMMITTED"),
        sa.Column("raw_unit_identifier", sa.String(length=128), nullable=False),
        sa.Column("refrigerant_ashrae_code", sa.String(length=32), nullable=True),
        sa.Column("lbs_added", sa.Float(), nullable=True),
        sa.Column("lbs_recovered", sa.Float(), nullable=True),
        sa.Column("lbs_purged_98pct", sa.Float(), nullable=True),
        sa.Column("linked_seasonal_removal_id", sa.String(length=64), nullable=True),
        sa.Column("technician_name", sa.String(length=128), nullable=True),
        sa.Column("epa_608_cert", sa.String(length=64), nullable=True),
        sa.Column("verification_method", sa.String(length=128), nullable=True),
        sa.Column("verification_passed", sa.Boolean(), nullable=True),
        sa.Column("leak_location_notes", sa.Text(), nullable=True),
        sa.Column("defects_json", sa.JSON(), nullable=False),
        sa.Column("calc_snapshot_json", sa.JSON(), nullable=False),
        sa.Column("baseline_token_hash", sa.String(length=64), nullable=True),
        sa.Column("baseline_token_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline_token_revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline_token_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_events_ledger_tenant_id", "events_ledger", ["tenant_id"])
    op.create_index("ix_events_ledger_facility_id", "events_ledger", ["facility_id"])
    op.create_index("ix_events_ledger_circuit_id", "events_ledger", ["circuit_id"])
    op.create_index("ix_events_ledger_source_sha256", "events_ledger", ["source_sha256"])
    op.create_index("ix_events_ledger_service_date", "events_ledger", ["service_date"])
    op.create_index("ix_events_ledger_status", "events_ledger", ["status"])
    op.create_index("ix_events_ledger_baseline_token_hash", "events_ledger", ["baseline_token_hash"], unique=True)
    op.create_index("ix_events_tenant_facility", "events_ledger", ["tenant_id", "facility_id"])

    op.create_table(
        "compliance_clocks",
        sa.Column("clock_id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default"),
        sa.Column("facility_id", sa.String(length=64), nullable=False),
        sa.Column("circuit_id", sa.String(length=64), sa.ForeignKey("circuits.circuit_id"), nullable=False),
        sa.Column("trigger_event_id", sa.String(length=64), sa.ForeignKey("events_ledger.event_id"), nullable=False),
        sa.Column("clock_type", sa.String(length=40), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("completion_token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("token_revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("token_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by_event_id", sa.String(length=64), sa.ForeignKey("events_ledger.event_id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_compliance_clocks_tenant_id", "compliance_clocks", ["tenant_id"])
    op.create_index("ix_compliance_clocks_facility_id", "compliance_clocks", ["facility_id"])
    op.create_index("ix_compliance_clocks_circuit_id", "compliance_clocks", ["circuit_id"])
    op.create_index("ix_compliance_clocks_due_date", "compliance_clocks", ["due_date"])
    op.create_index("ix_compliance_clocks_status", "compliance_clocks", ["status"])
    op.create_index("ix_compliance_clocks_completion_token_hash", "compliance_clocks", ["completion_token_hash"], unique=True)
    op.create_index("ix_clocks_tenant_facility", "compliance_clocks", ["tenant_id", "facility_id"])

    op.create_table(
        "tenant_webhook_bindings",
        sa.Column("binding_id", sa.String(length=64), primary_key=True),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("external_key", sa.String(length=256), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("facility_id", sa.String(length=64), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("provider", "external_key", name="uq_webhook_binding_provider_key"),
    )
    op.create_index("ix_tenant_webhook_bindings_tenant_id", "tenant_webhook_bindings", ["tenant_id"])

    op.create_table(
        "tenant_oauth_tokens",
        sa.Column("token_id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False, server_default="QBO"),
        sa.Column("realm_id", sa.String(length=64), nullable=False),
        sa.Column("access_token", sa.Text(), nullable=False),
        sa.Column("refresh_token", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "provider", "realm_id", name="uq_oauth_tenant_provider_realm"),
    )
    op.create_index("ix_tenant_oauth_tokens_tenant_id", "tenant_oauth_tokens", ["tenant_id"])

    op.create_table(
        "tenant_subscriptions",
        sa.Column("tenant_id", sa.String(length=64), primary_key=True),
        sa.Column("stripe_customer_id", sa.String(length=128), nullable=True),
        sa.Column("stripe_subscription_id", sa.String(length=128), nullable=True, unique=True),
        sa.Column("plan_code", sa.String(length=64), nullable=False, server_default="ap_gate_49_site_mo"),
        sa.Column("unit_price_cents", sa.Integer(), nullable=False, server_default="4900"),
        sa.Column("site_quantity", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="TRIALING"),
        sa.Column("current_period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_tenant_subscriptions_stripe_customer_id", "tenant_subscriptions", ["stripe_customer_id"])


def downgrade() -> None:
    op.drop_table("tenant_subscriptions")
    op.drop_table("tenant_oauth_tokens")
    op.drop_table("tenant_webhook_bindings")
    op.drop_table("compliance_clocks")
    op.drop_table("events_ledger")
    op.drop_table("circuits")
