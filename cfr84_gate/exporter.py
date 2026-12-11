"""Tenant-isolated Audit ZIP Packet (3-yr / 5-yr) and EPA CDX/HAWK 2024-compatible .xlsx exporter."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import datetime, timezone
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from cfr84_gate.extractor import ImmutableVault
from cfr84_gate.math_engine import STATE_OVERRIDES
from cfr84_gate.models import Circuit, ComplianceClock, EventLedger
from cfr84_gate.security import STATUTORY_VALIDATION_NOTICE


def generate_audit_zip(
    session: Session,
    facility_id: str,
    vault: ImmutableVault,
    tenant_id: str = "default",
) -> bytes:
    """Build a tenant-scoped 3-yr/5-yr Audit ZIP Packet with chronological source PDFs, sha256_manifest.json, and arithmetic_ledger.csv."""
    circuits = (
        session.execute(
            select(Circuit).where(
                and_(Circuit.tenant_id == tenant_id, Circuit.facility_id == facility_id)
            )
        )
        .scalars()
        .all()
    )
    events = (
        session.execute(
            select(EventLedger)
            .where(and_(EventLedger.tenant_id == tenant_id, EventLedger.facility_id == facility_id))
            .order_by(EventLedger.service_date.asc(), EventLedger.created_at.asc())
        )
        .scalars()
        .all()
    )
    clocks = (
        session.execute(
            select(ComplianceClock)
            .where(
                and_(ComplianceClock.tenant_id == tenant_id, ComplianceClock.facility_id == facility_id)
            )
            .order_by(ComplianceClock.due_date.asc())
        )
        .scalars()
        .all()
    )

    retention_years = 3
    for ckt in circuits:
        rule = STATE_OVERRIDES.get(ckt.state_code.upper())
        if rule and rule["retention_yrs"] > retention_years:
            retention_years = rule["retention_yrs"]

    buf = io.BytesIO()
    manifest_files: list[dict[str, Any]] = []

    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        seen_keys: set[str] = set()
        for evt in events:
            date_prefix = evt.service_date.isoformat() if evt.service_date else "undated"
            ext = ".pdf"
            if "." in evt.r2_key:
                ext = "." + evt.r2_key.rsplit(".", 1)[1]
            arcname = f"source_pdfs/{date_prefix}_{evt.event_id}_{evt.source_sha256[:12]}{ext}"

            raw = vault.read_bytes(evt.r2_key)
            if raw is None:
                raw = (
                    f"Vault placeholder for {evt.r2_key} (SHA-256: {evt.source_sha256})\n"
                ).encode("utf-8")

            if arcname not in seen_keys:
                zf.writestr(arcname, raw)
                seen_keys.add(arcname)

            manifest_files.append(
                {
                    "archive_path": arcname,
                    "event_id": evt.event_id,
                    "circuit_id": evt.circuit_id,
                    "service_date": evt.service_date.isoformat() if evt.service_date else None,
                    "event_type": evt.event_type,
                    "status": evt.status,
                    "source_sha256": evt.source_sha256,
                    "r2_key": evt.r2_key,
                    "invoice_number": evt.invoice_number,
                    "vendor_name": evt.vendor_name,
                }
            )

        csv_buf = io.StringIO()
        fieldnames = [
            "event_id",
            "tenant_id",
            "facility_id",
            "circuit_id",
            "service_date",
            "event_type",
            "status",
            "vendor_name",
            "invoice_number",
            "epa_608_cert",
            "refrigerant_ashrae_code",
            "lbs_added",
            "lbs_purged_98pct",
            "lbs_recovered",
            "method_locked",
            "leak_rate_pct",
            "federal_threshold_pct",
            "federal_exceeded",
            "state_repair_triggered",
            "binding_repair_due",
            "cy_raw_cumulative_pct",
            "cy_adjusted_cumulative_pct",
            "chronic_125_flag",
            "retention_until",
            "source_sha256",
        ]
        writer = csv.DictWriter(csv_buf, fieldnames=fieldnames)
        writer.writeheader()
        for evt in events:
            snap = evt.calc_snapshot_json or {}
            writer.writerow(
                {
                    "event_id": evt.event_id,
                    "tenant_id": evt.tenant_id,
                    "facility_id": evt.facility_id,
                    "circuit_id": evt.circuit_id or "",
                    "service_date": evt.service_date.isoformat() if evt.service_date else "",
                    "event_type": evt.event_type,
                    "status": evt.status,
                    "vendor_name": evt.vendor_name,
                    "invoice_number": evt.invoice_number,
                    "epa_608_cert": evt.epa_608_cert or "",
                    "refrigerant_ashrae_code": evt.refrigerant_ashrae_code or "",
                    "lbs_added": evt.lbs_added if evt.lbs_added is not None else "",
                    "lbs_purged_98pct": evt.lbs_purged_98pct if evt.lbs_purged_98pct is not None else "",
                    "lbs_recovered": evt.lbs_recovered if evt.lbs_recovered is not None else "",
                    "method_locked": snap.get("method_locked", ""),
                    "leak_rate_pct": snap.get("leak_rate_pct", ""),
                    "federal_threshold_pct": snap.get("federal_threshold_pct", ""),
                    "federal_exceeded": snap.get("federal_exceeded", ""),
                    "state_repair_triggered": snap.get("state_repair_triggered", ""),
                    "binding_repair_due": snap.get("binding_repair_due", ""),
                    "cy_raw_cumulative_pct": snap.get("cy_raw_cumulative_pct", ""),
                    "cy_adjusted_cumulative_pct": snap.get("cy_adjusted_cumulative_pct", ""),
                    "chronic_125_flag": snap.get("chronic_125_flag", ""),
                    "retention_until": snap.get("retention_until", ""),
                    "source_sha256": evt.source_sha256,
                }
            )
        zf.writestr("arithmetic_ledger.csv", csv_buf.getvalue().encode("utf-8"))

        manifest = {
            "schema_version": "cfr84-audit-packet/1.1",
            "tenant_id": tenant_id,
            "facility_id": facility_id,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "retention_policy_years": retention_years,
            "storage_backend": "cloudflare_r2" if vault.r2_enabled else "local_vault",
            "validation_notice": STATUTORY_VALIDATION_NOTICE,
            "circuit_count": len(circuits),
            "event_count": len(events),
            "open_clock_count": sum(1 for c in clocks if c.status == "OPEN"),
            "documents": manifest_files,
            "clocks": [
                {
                    "clock_id": c.clock_id,
                    "circuit_id": c.circuit_id,
                    "clock_type": c.clock_type,
                    "due_date": c.due_date.isoformat(),
                    "status": c.status,
                    "closed_by_event_id": c.closed_by_event_id,
                }
                for c in clocks
            ],
        }
        zf.writestr("sha256_manifest.json", json.dumps(manifest, indent=2).encode("utf-8"))

    return buf.getvalue()


def generate_hawk_xlsx(
    session: Session,
    facility_id: str,
    reporting_year: int = 2026,
    tenant_id: str = "default",
) -> bytes:
    """Generate a tenant-scoped EPA CDX / HFC-ODS-R HAWK 2024-compatible .xlsx workbook for >= 125% chronic leakers."""
    circuits = (
        session.execute(
            select(Circuit).where(
                and_(Circuit.tenant_id == tenant_id, Circuit.facility_id == facility_id)
            )
        )
        .scalars()
        .all()
    )
    events = (
        session.execute(
            select(EventLedger)
            .where(
                and_(
                    EventLedger.tenant_id == tenant_id,
                    EventLedger.facility_id == facility_id,
                    EventLedger.status == "COMMITTED",
                )
            )
            .order_by(EventLedger.service_date.asc())
        )
        .scalars()
        .all()
    )

    cy_stats: dict[str, dict[str, Any]] = {}
    for ckt in circuits:
        ckt_events = [
            e
            for e in events
            if e.circuit_id == ckt.circuit_id
            and e.service_date is not None
            and e.service_date.year == reporting_year
            and e.event_type in ("REFRIGERANT_ADDITION", "SEASONAL_VARIANCE_ADDITION")
            and not (e.event_type == "SEASONAL_VARIANCE_ADDITION" and e.linked_seasonal_removal_id)
        ]
        raw_lbs = sum(float(e.lbs_added or 0.0) for e in ckt_events)
        purged_lbs = sum(float(e.lbs_purged_98pct or 0.0) for e in ckt_events)
        adj_lbs = max(raw_lbs - purged_lbs, 0.0)
        raw_pct = (raw_lbs / ckt.full_charge_lbs) * 100.0 if ckt.full_charge_lbs > 0 else 0.0
        adj_pct = (adj_lbs / ckt.full_charge_lbs) * 100.0 if ckt.full_charge_lbs > 0 else 0.0
        cy_stats[ckt.circuit_id] = {
            "circuit": ckt,
            "events": ckt_events,
            "raw_lbs": round(raw_lbs, 2),
            "purged_lbs": round(purged_lbs, 2),
            "adj_lbs": round(adj_lbs, 2),
            "raw_pct": round(raw_pct, 2),
            "adj_pct": round(adj_pct, 2),
            "is_chronic": raw_pct >= 125.0,
        }

    chronic_records = [v for v in cy_stats.values() if v["is_chronic"]]

    wb = Workbook()
    header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    title_font = Font(name="Calibri", size=14, bold=True, color="1F4E78")

    ws_sum = wb.active
    ws_sum.title = "Facility_Summary"
    ws_sum["A1"] = "EPA CDX / HFC-ODS-R HAWK Chronic Leaker Report (40 CFR § 84.106(j))"
    ws_sum["A1"].font = title_font
    summary_rows = [
        ("Tenant ID", tenant_id),
        ("Facility ID", facility_id),
        ("Reporting Calendar Year", reporting_year),
        ("Statutory Filing Deadline", f"{reporting_year + 1}-03-01"),
        ("Total Registered Circuits", len(circuits)),
        ("Chronic Leaker Circuits (>= 125% Full Charge)", len(chronic_records)),
        ("Generated UTC", datetime.now(timezone.utc).isoformat()),
        ("Independent Validation Notice", STATUTORY_VALIDATION_NOTICE),
    ]
    for r_idx, (label, val) in enumerate(summary_rows, start=3):
        ws_sum.cell(row=r_idx, column=1, value=label).font = Font(bold=True)
        cell = ws_sum.cell(row=r_idx, column=2, value=val)
        cell.alignment = Alignment(wrap_text=True)
    ws_sum.column_dimensions["A"].width = 44
    ws_sum.column_dimensions["B"].width = 72

    ws_ckt = wb.create_sheet("Chronic_Leaker_Circuits")
    ckt_headers = [
        "Circuit ID",
        "Unit Identifier",
        "State",
        "Appliance Category",
        "Refrigerant (ASHRAE)",
        "100-yr GWP",
        "Full Charge (lbs)",
        "Full Charge Method",
        "CY Raw Added (lbs)",
        "CY Purged/Destroyed >=98% (lbs)",
        "CY Exclusion-Adjusted Added (lbs)",
        "CY Raw Leak %",
        "CY Adjusted Leak %",
        "HAWK Filing Due",
    ]
    for col_idx, text in enumerate(ckt_headers, start=1):
        cell = ws_ckt.cell(row=1, column=col_idx, value=text)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    for row_idx, rec in enumerate(chronic_records, start=2):
        ckt: Circuit = rec["circuit"]
        values = [
            ckt.circuit_id,
            ckt.unit_identifier,
            ckt.state_code,
            ckt.category,
            ckt.refrigerant,
            ckt.gwp_100,
            ckt.full_charge_lbs,
            ckt.full_charge_method,
            rec["raw_lbs"],
            rec["purged_lbs"],
            rec["adj_lbs"],
            rec["raw_pct"],
            rec["adj_pct"],
            f"{reporting_year + 1}-03-01",
        ]
        for col_idx, val in enumerate(values, start=1):
            ws_ckt.cell(row=row_idx, column=col_idx, value=val)

    for col in ws_ckt.columns:
        ws_ckt.column_dimensions[col[0].column_letter].width = 20

    ws_evt = wb.create_sheet("Service_Events_Detail")
    evt_headers = [
        "Event ID",
        "Circuit ID",
        "Service Date",
        "Event Type",
        "Vendor",
        "Invoice #",
        "Technician",
        "EPA 608 Cert #",
        "Refrigerant",
        "Lbs Added",
        "Lbs Purged 98%",
        "Source SHA-256",
    ]
    for col_idx, text in enumerate(evt_headers, start=1):
        cell = ws_evt.cell(row=1, column=col_idx, value=text)
        cell.fill = header_fill
        cell.font = header_font

    evt_row = 2
    for rec in chronic_records:
        for evt in rec["events"]:
            vals = [
                evt.event_id,
                evt.circuit_id,
                evt.service_date.isoformat() if evt.service_date else "",
                evt.event_type,
                evt.vendor_name,
                evt.invoice_number,
                evt.technician_name or "",
                evt.epa_608_cert or "",
                evt.refrigerant_ashrae_code or "",
                evt.lbs_added or 0.0,
                evt.lbs_purged_98pct or 0.0,
                evt.source_sha256,
            ]
            for col_idx, val in enumerate(vals, start=1):
                ws_evt.cell(row=evt_row, column=col_idx, value=val)
            evt_row += 1

    for col in ws_evt.columns:
        ws_evt.column_dimensions[col[0].column_letter].width = 20

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
