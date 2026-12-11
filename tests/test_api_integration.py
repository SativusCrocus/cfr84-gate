"""End-to-end FastAPI integration tests covering webhooks, tiered VLM escalation, magic links, and exports."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from cfr84_gate.api import create_app
from cfr84_gate.extractor import ImmutableVault, TieredVLMExtractor
from cfr84_gate.security import APIKeyRegistry, compute_qbo_signature

FIXTURES = Path(__file__).parent.parent / "fixtures"
TEST_API_KEY = "sk_test_tenant_a_001"
TEST_QBO_SECRET = "qbo_test_verifier_secret"
TEST_POSTMARK_SECRET = "pm_test_webhook_secret"
TEST_REALM_ID = "934145210001"
TEST_INTAKE_EMAIL = "site-fac_ca_oakland_04@ingest.cfr84.local"


def _build_test_client(tmp_path: Path, extractor: TieredVLMExtractor | None = None) -> TestClient:
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    vault_dir = str(tmp_path / "vault")
    registry = APIKeyRegistry(
        keys={
            TEST_API_KEY: {
                "tenant_id": "tenant_a",
                "role": "admin",
                "facilities": [
                    "fac_ca_oakland_04",
                    "fac_tx_dallas_01",
                    "fac_tx_dallas_02",
                    "fac_ny_albany_01",
                    "fac_wa_seattle_01",
                ],
            }
        }
    )
    app = create_app(
        database_url=db_url,
        vault_dir=vault_dir,
        extractor=extractor,
        api_key_registry=registry,
        webhook_secrets={
            "qbo": TEST_QBO_SECRET,
            "postmark": TEST_POSTMARK_SECRET,
            "resend": "",
            "ses": "",
        },
        require_webhook_signatures=True,
    )
    client = TestClient(app)
    auth = {"X-API-Key": TEST_API_KEY}
    # Register trusted server-side webhook bindings (P0)
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth,
            json={"provider": "QBO_REALM", "external_key": TEST_REALM_ID, "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth,
            json={"provider": "INBOUND_EMAIL", "external_key": TEST_INTAKE_EMAIL, "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )
    return client


def _post_qbo_signed(client: TestClient, body_dict: dict) -> object:
    payload = {"realmId": TEST_REALM_ID, **body_dict}
    raw = json.dumps(payload).encode("utf-8")
    sig = compute_qbo_signature(raw, TEST_QBO_SECRET)
    return client.post(
        "/webhooks/qbo",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "intuit-signature": sig,
        },
    )


def test_tiered_vlm_escalation_on_low_confidence_and_lump_sum(tmp_path: Path):
    """Tier 1 confidence < 0.92 or lump-sum suspicion automatically escalates to Tier 2 Claude Sonnet 4.6."""
    calls: list[str] = []

    def mock_tier1(content: bytes, mime_type: str, sha: str) -> dict:
        calls.append("TIER1")
        return {
            "source_sha256": sha,
            "vendor_name": "Handwritten HVAC Co",
            "invoice_number": "HW-101",
            "service_date": "2026-08-10",
            "epa_608_cert_number": "EPA-12345",
            "is_lump_sum_refrigerant_suspected": False,
            "extraction_confidence": 0.81,
            "line_events": [
                {
                    "event_type": "REFRIGERANT_ADDITION",
                    "raw_unit_identifier": "Rack A MedTemp",
                    "refrigerant_ashrae_code": "R-404A",
                    "lbs_added": 5.0,
                }
            ],
        }

    def mock_tier2(content: bytes, mime_type: str, sha: str) -> dict:
        calls.append("TIER2")
        return {
            "source_sha256": sha,
            "vendor_name": "Handwritten HVAC Co",
            "invoice_number": "HW-101",
            "service_date": "2026-08-10",
            "epa_608_cert_number": "EPA-12345",
            "is_lump_sum_refrigerant_suspected": False,
            "extraction_confidence": 0.96,
            "line_events": [
                {
                    "event_type": "REFRIGERANT_ADDITION",
                    "raw_unit_identifier": "Rack A MedTemp",
                    "refrigerant_ashrae_code": "R-404A",
                    "lbs_added": 5.5,
                }
            ],
        }

    vault = ImmutableVault.from_env(tmp_path / "vault")
    extractor = TieredVLMExtractor(vault=vault, tier1_caller=mock_tier1, tier2_caller=mock_tier2)
    event, r2_key = extractor.extract_document(
        content=b"%PDF-1.4 fake scanned handwritten ticket",
        filename="scan_hw_101.pdf",
        facility_id="fac_ca_oakland_04",
        mime_type="application/pdf",
        tenant_id="tenant_a",
    )

    assert calls == ["TIER1", "TIER2"]
    assert event.extraction_tier == "TIER2_CLAUDE_SONNET_4_6"
    assert event.line_events[0].lbs_added == 5.5
    assert vault.read_bytes(r2_key) == b"%PDF-1.4 fake scanned handwritten ticket"


def test_full_ap_gate_lifecycle_exports_and_magic_link(tmp_path: Path):
    client = _build_test_client(tmp_path)
    auth_headers = {"X-API-Key": TEST_API_KEY}

    # 1. Bootstrap circuits via authenticated CSV upload
    csv_bytes = (FIXTURES / "sample_circuits.csv").read_bytes()
    resp_csv = client.post(
        "/circuits/upload-csv",
        files={"file": ("sample_circuits.csv", csv_bytes, "text/csv")},
        headers=auth_headers,
    )
    assert resp_csv.status_code == 200
    assert resp_csv.json()["created"] == 5

    # 2. Lump-sum trap via signed QBO webhook -> HOLD_COMPLIANCE + bounce-back email + QBO hold action
    lump_sum = json.loads((FIXTURES / "invoice_lump_sum_trap.json").read_text())
    resp_hold = _post_qbo_signed(
        client,
        {"bill_id": "QBO-4821", "invoice_event": lump_sum},
    )
    assert resp_hold.status_code == 200
    hold_data = resp_hold.json()
    assert hold_data["status"] == "HOLD_COMPLIANCE"
    assert hold_data["qbo_hold_action"]["ap_status"] == "ON_HOLD"
    assert "40 CFR § 84.106(l)(2)" in hold_data["bounce_back_email"]["text"]

    # 3. Compliant CA Rack A addition via signed Postmark inbound email webhook -> opens 14-day repair clock
    ca_bytes = (FIXTURES / "invoice_ca_carb_rack_a.json").read_bytes()
    resp_email = client.post(
        "/webhooks/inbound-email",
        headers={
            "X-Postmark-Webhook-Secret": TEST_POSTMARK_SECRET,
        },
        json={
            "From": "billing@pcr-hvac.example",
            "To": TEST_INTAKE_EMAIL,
            "Subject": "HVAC Refrigerant Service Invoice INV-CA-8814",
            "TextBody": "R-404A recharge on Rack A MedTemp",
            "Attachments": [
                {
                    "Name": "inv_ca_8814.json",
                    "ContentType": "application/json",
                    "Content": base64.b64encode(ca_bytes).decode("ascii"),
                }
            ],
        },
    )
    assert resp_email.status_code == 200
    email_data = resp_email.json()
    assert email_data["provider"] == "POSTMARK"
    assert email_data["signature_verified_by"] == "POSTMARK"
    outcome = email_data["outcomes"][0]
    assert outcome["status"] == "COMMITTED"
    line_res = outcome["results"][0]
    assert line_res["calculation"]["binding_repair_due"] == "2026-08-28"
    repair_clock = line_res["clocks_opened"][0]
    assert repair_clock["clock_type"] == "REPAIR_14D"
    token = repair_clock["completion_token"]

    # 4. Zero-login magic-link closure (GET form + POST initial verification -> opens 10-day follow-up clock)
    resp_form = client.get(f"/clocks/{token}/complete")
    assert resp_form.status_code == 200
    assert "40 CFR § 84.106 Zero-Login Clock Closure" in resp_form.text

    resp_close = client.post(
        f"/clocks/{token}/complete",
        json={
            "service_date": "2026-08-20",
            "technician_name": "J. Chen",
            "epa_608_cert_number": "EPA-608-UNIV-55109",
            "verification_test_method": "Standing Nitrogen Pressure Test",
            "verification_test_passed": True,
        },
    )
    assert resp_close.status_code == 200
    close_data = resp_close.json()
    assert close_data["status"] == "CLOSED"
    assert close_data["followup_clocks_opened"][0]["clock_type"] == "FOLLOWUP_VERIFICATION_10D"
    assert close_data["followup_clocks_opened"][0]["due_date"] == "2026-08-30"

    # 5. Unrecognized unit -> NEEDS_BASELINE_CONFIRMATION -> 1-click owner confirmation
    unknown_inv = json.loads((FIXTURES / "invoice_ca_carb_rack_a.json").read_text())
    unknown_inv["invoice_number"] = "INV-CA-NEW-UNIT"
    unknown_inv["line_events"][0]["raw_unit_identifier"] = "Walk-In Freezer #9"
    unknown_inv["line_events"][0]["serial_number"] = "SN-NEW-900"
    resp_unknown = _post_qbo_signed(
        client,
        {"bill_id": "QBO-999", "invoice_event": unknown_inv},
    )
    assert resp_unknown.status_code == 200
    assert resp_unknown.json()["status"] == "NEEDS_BASELINE_CONFIRMATION"
    b_token = resp_unknown.json()["results"][0]["baseline_token"]

    resp_confirm = client.post(
        f"/baseline/{b_token}/confirm",
        json={
            "unit_identifier": "Walk-In Freezer #9",
            "state_code": "CA",
            "category": "COMMERCIAL_REFRIGERATION",
            "full_charge_lbs": 60.0,
            "full_charge_method": "NAMEPLATE",
            "refrigerant": "R-404A",
            "method_locked": "ROLLING_AVERAGE",
        },
    )
    assert resp_confirm.status_code == 200
    assert resp_confirm.json()["status"] == "CONFIRMED_AND_COMMITTED"

    # 6. Trigger 125% chronic leaker on Rack A (55 lb charge; already added 8 lb, add 65 lb -> 73/55 = 132.73%)
    chronic_inv = json.loads((FIXTURES / "invoice_ca_carb_rack_a.json").read_text())
    chronic_inv["invoice_number"] = "INV-CA-CHRONIC-99"
    chronic_inv["service_date"] = "2026-10-10"
    chronic_inv["line_events"][0]["lbs_added"] = 65.0
    resp_chronic = _post_qbo_signed(
        client,
        {"bill_id": "QBO-905", "invoice_event": chronic_inv},
    )
    assert resp_chronic.status_code == 200
    assert resp_chronic.json()["results"][0]["calculation"]["chronic_125_flag"] is True

    # 7. Export 5-year Audit ZIP Packet (authenticated)
    resp_zip = client.get("/facilities/fac_ca_oakland_04/export-audit-zip", headers=auth_headers)
    assert resp_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(resp_zip.content)) as zf:
        names = zf.namelist()
        assert "sha256_manifest.json" in names
        assert "arithmetic_ledger.csv" in names
        assert any(n.startswith("source_pdfs/") for n in names)
        manifest = json.loads(zf.read("sha256_manifest.json"))
        assert manifest["retention_policy_years"] == 5
        assert manifest["tenant_id"] == "tenant_a"
        assert "INDEPENDENT VALIDATION NOTICE" in manifest["validation_notice"]

    # 8. Export EPA HAWK 2024-compatible .xlsx workbook (authenticated)
    resp_xlsx = client.get(
        "/facilities/fac_ca_oakland_04/export-hawk-xlsx?reporting_year=2026",
        headers=auth_headers,
    )
    assert resp_xlsx.status_code == 200
    wb = load_workbook(io.BytesIO(resp_xlsx.content))
    assert wb.sheetnames == ["Facility_Summary", "Chronic_Leaker_Circuits", "Service_Events_Detail"]
    ws_ckt = wb["Chronic_Leaker_Circuits"]
    assert ws_ckt["A2"].value == "ckt_rack_a_medtemp"
    assert ws_ckt["L2"].value == 132.73
    assert ws_ckt["N2"].value == "2027-03-01"


def test_free_backfill_scanner_shows_annualizing_vs_rolling_divergence(tmp_path: Path):
    client = _build_test_client(tmp_path)
    ev1 = json.loads((FIXTURES / "invoice_topoff_30d_event1.json").read_text())
    ev2 = json.loads((FIXTURES / "invoice_topoff_30d_event2.json").read_text())
    lump = json.loads((FIXTURES / "invoice_lump_sum_trap.json").read_text())

    resp = client.post(
        "/tools/backfill-scanner",
        json={
            "facility_id": "demo_grocer_01",
            "circuits": [
                {
                    "circuit_id": "ckt_cooler_50",
                    "unit_identifier": "Walk-In Cooler #2",
                    "state_code": "TX",
                    "category": "COMMERCIAL_REFRIGERATION",
                    "full_charge_lbs": 50.0,
                    "refrigerant": "R-448A",
                }
            ],
            "invoices": [ev1, ev2, lump],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["invoices_scanned"] == 3
    assert len(data["incomplete_invoices"]) == 1
    assert "INDEPENDENT VALIDATION NOTICE" in data["validation_notice"]
    second_eval = data["evaluations"][1]
    assert second_eval["annualizing"]["leak_rate_pct"] == 48.67
    assert second_eval["annualizing"]["federal_exceeded"] is True
    assert second_eval["rolling_average"]["leak_rate_pct"] == 8.0
    assert second_eval["rolling_average"]["federal_exceeded"] is False
