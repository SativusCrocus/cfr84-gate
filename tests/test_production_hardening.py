"""Production-hardening test suite: auth, tenant isolation, HMAC webhooks, live QBO/R2, magic-link security & scanner UI."""

from __future__ import annotations

import base64
import json
import time
from datetime import timedelta
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from cfr84_gate.ap_gate import QBOClient
from cfr84_gate.api import create_app
from cfr84_gate.extractor import ImmutableVault
from cfr84_gate.models import ComplianceClock, utcnow
from cfr84_gate.security import (
    APIKeyRegistry,
    compute_qbo_signature,
    compute_svix_signature,
    hash_token,
)

FIXTURES = Path(__file__).parent.parent / "fixtures"
KEY_TENANT_A = "sk_live_tenant_a"
KEY_TENANT_B = "sk_live_tenant_b"
QBO_SECRET = "qbo_prod_verifier_999"
RESEND_SECRET = "whsec_" + base64.b64encode(b"resend_svix_test_secret_32bytes!").decode("ascii")
REALM_A = "9341452100"
EMAIL_A = "site-fac_ca_oakland_04@ingest.cfr84.app"


def test_api_authentication_and_strict_tenant_isolation(tmp_path: Path):
    registry = APIKeyRegistry(
        keys={
            KEY_TENANT_A: {"tenant_id": "tenant_a", "facilities": ["fac_ca_oakland_04"]},
            KEY_TENANT_B: {"tenant_id": "tenant_b", "facilities": ["fac_tx_other"]},
        }
    )
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'auth.db'}",
        vault_dir=str(tmp_path / "vault"),
        api_key_registry=registry,
        webhook_secrets={"qbo": QBO_SECRET},
    )
    client = TestClient(app)

    # 1. Unauthenticated export -> 401
    assert client.get("/facilities/fac_ca_oakland_04/export-audit-zip").status_code == 401
    assert client.get("/facilities/fac_ca_oakland_04/export-hawk-xlsx").status_code == 401

    # 2. Invalid API key -> 401
    assert (
        client.get("/facilities/fac_ca_oakland_04/export-audit-zip", headers={"X-API-Key": "bad"}).status_code
        == 401
    )

    # 3. Cross-tenant facility access -> 403 Forbidden
    assert (
        client.get(
            "/facilities/fac_ca_oakland_04/export-audit-zip",
            headers={"Authorization": f"Bearer {KEY_TENANT_B}"},
        ).status_code
        == 403
    )

    # 4. Authorized Tenant A succeeds -> 200
    assert (
        client.get(
            "/facilities/fac_ca_oakland_04/export-audit-zip",
            headers={"Authorization": f"Bearer {KEY_TENANT_A}"},
        ).status_code
        == 200
    )


def test_webhook_signature_verification_qbo_and_resend_svix(tmp_path: Path):
    registry = APIKeyRegistry(keys={KEY_TENANT_A: {"tenant_id": "tenant_a"}})
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'sig.db'}",
        vault_dir=str(tmp_path / "vault"),
        api_key_registry=registry,
        webhook_secrets={"qbo": QBO_SECRET, "resend": RESEND_SECRET},
        require_webhook_signatures=True,
    )
    client = TestClient(app)
    auth = {"X-API-Key": KEY_TENANT_A}
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth,
            json={"provider": "QBO_REALM", "external_key": REALM_A, "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth,
            json={"provider": "INBOUND_EMAIL", "external_key": EMAIL_A, "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )

    lump = json.loads((FIXTURES / "invoice_lump_sum_trap.json").read_text())
    qbo_raw = json.dumps({"realmId": REALM_A, "bill_id": "77", "invoice_event": lump}).encode()

    # Forged / missing QBO signature -> 401
    assert client.post("/webhooks/qbo", content=qbo_raw, headers={"Content-Type": "application/json"}).status_code == 401
    assert (
        client.post(
            "/webhooks/qbo",
            content=qbo_raw,
            headers={"Content-Type": "application/json", "intuit-signature": "forged=="},
        ).status_code
        == 401
    )

    # Valid QBO signature -> 200
    valid_qbo_sig = compute_qbo_signature(qbo_raw, QBO_SECRET)
    assert (
        client.post(
            "/webhooks/qbo",
            content=qbo_raw,
            headers={"Content-Type": "application/json", "intuit-signature": valid_qbo_sig},
        ).status_code
        == 200
    )

    # Resend / Svix HMAC-SHA256 verification & timestamp replay rejection
    resend_body = json.dumps(
        {
            "type": "email.received",
            "data": {
                "from": "billing@vendor.example",
                "to": [EMAIL_A],
                "subject": "Office supplies receipt",
                "text": "Paper towels",
                "attachments": [],
            },
        }
    ).encode()
    now_ts = str(int(time.time()))
    svix_id = "msg_test_001"
    valid_svix = compute_svix_signature(resend_body, svix_id, now_ts, RESEND_SECRET)

    # Valid Svix signature -> 200
    r_ok = client.post(
        "/webhooks/inbound-email",
        content=resend_body,
        headers={
            "Content-Type": "application/json",
            "svix-id": svix_id,
            "svix-timestamp": now_ts,
            "svix-signature": valid_svix,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["signature_verified_by"] == "RESEND"

    # Expired Svix timestamp (> 5 min old) -> 401 replay rejected
    old_ts = str(int(time.time()) - 900)
    stale_svix = compute_svix_signature(resend_body, svix_id, old_ts, RESEND_SECRET)
    r_stale = client.post(
        "/webhooks/inbound-email",
        content=resend_body,
        headers={
            "Content-Type": "application/json",
            "svix-id": svix_id,
            "svix-timestamp": old_ts,
            "svix-signature": stale_svix,
        },
    )
    assert r_stale.status_code == 401


def test_live_qbo_client_enforces_payment_hold_and_release():
    """Verify QBOClient quarantines APAccountRef, defers DueDate to 2099-12-31, and restores on release."""
    recorded_requests: list[tuple[str, str, dict | None]] = []
    bill_state = {
        "Id": "4821",
        "SyncToken": "3",
        "DueDate": "2026-09-15",
        "APAccountRef": {"value": "33", "name": "Accounts Payable (A/P)"},
        "PrivateNote": "Net-30",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else None
        recorded_requests.append((request.method, str(request.url), body))
        if request.method == "GET":
            return httpx.Response(200, json={"Bill": dict(bill_state)})
        # Apply sparse update to simulated QBO bill state
        assert body is not None
        bill_state["SyncToken"] = str(int(bill_state["SyncToken"]) + 1)
        for k in ("DueDate", "APAccountRef", "PrivateNote"):
            if k in body:
                bill_state[k] = body[k]
        return httpx.Response(200, json={"Bill": dict(bill_state)})

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    qbo = QBOClient(
        access_token="oauth_live_token",
        realm_id=REALM_A,
        hold_ap_account_id="99",
        hold_ap_account_name="Compliance Hold Clearing (AP)",
        base_url="https://sandbox-quickbooks.api.intuit.com",
        http_client=mock_http,
    )
    res = qbo.hold_bill(
        bill_id="4821",
        invoice_number="INV-4821",
        defects=["Lump-sum refrigerant billing detected."],
    )

    assert res["qbo_action"] == "PAYMENT_HOLD_ENFORCED"
    assert res["executed_live"] is True
    assert res["payment_hold_enforced"] is True
    assert res["ap_status"] == "QUARANTINED_ON_HOLD"
    assert res["sync_token_before"] == "3"
    assert res["sync_token_after"] == "4"
    assert res["deferred_due_date"] == "2099-12-31"
    assert res["quarantine_ap_account_id"] == "99"

    hold_post_body = recorded_requests[1][2]
    assert hold_post_body is not None
    assert hold_post_body["sparse"] is True
    assert hold_post_body["DueDate"] == "2099-12-31"
    assert hold_post_body["APAccountRef"]["value"] == "99"
    assert "RESTORE_META=" in hold_post_body["PrivateNote"]

    # Release hold -> restores original APAccountRef & DueDate
    rel = qbo.release_bill_hold(bill_id="4821")
    assert rel["qbo_action"] == "PAYMENT_HOLD_RELEASED"
    assert rel["restored_due_date"] == "2026-09-15"
    assert rel["restored_ap_account_ref"]["value"] == "33"


def test_live_cloudflare_r2_sigv4_upload_and_download(tmp_path: Path):
    """Verify ImmutableVault executes signed SigV4 PUT with Object Lock headers and GET retrieval."""
    store: dict[str, bytes] = {}
    seen_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        assert auth.startswith("AWS4-HMAC-SHA256 Credential=r2_ak_123/")
        if request.method == "PUT":
            store[request.url.path] = request.content
            seen_headers.update(dict(request.headers))
            return httpx.Response(200)
        if request.method == "GET":
            if request.url.path in store:
                return httpx.Response(200, content=store[request.url.path])
            return httpx.Response(404)
        return httpx.Response(405)

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    vault = ImmutableVault(
        vault_dir=tmp_path / "unused_local",
        r2_bucket="cfr84-evidence",
        r2_endpoint_url="https://acct123.r2.cloudflarestorage.com",
        r2_access_key_id="r2_ak_123",
        r2_secret_access_key="r2_sk_secret_456",
        r2_object_lock_mode="COMPLIANCE",
        http_client=mock_http,
    )
    assert vault.r2_enabled is True
    payload = b"%PDF-1.4 immutable evidence pdf bytes"
    sha, key = vault.archive(payload, facility_id="fac_ca_04", filename="inv.pdf", retention_years=5, tenant_id="tenant_a")

    assert key.startswith("tenant_a/fac_ca_04/5yr/")
    assert seen_headers.get("x-amz-object-lock-mode") == "COMPLIANCE"
    assert "x-amz-object-lock-retain-until-date" in seen_headers
    assert seen_headers.get("x-amz-meta-sha256") == sha
    assert vault.read_bytes(key) == payload


def test_magic_link_expiry_revocation_rotation_and_replay_protection(tmp_path: Path):
    registry = APIKeyRegistry(keys={KEY_TENANT_A: {"tenant_id": "tenant_a"}})
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'magic.db'}",
        vault_dir=str(tmp_path / "vault"),
        api_key_registry=registry,
        webhook_secrets={"qbo": QBO_SECRET},
    )
    client = TestClient(app)
    auth = {"X-API-Key": KEY_TENANT_A}

    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth,
            json={"provider": "QBO_REALM", "external_key": REALM_A, "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )

    # Bootstrap circuits and open a 14-day repair clock
    csv_bytes = (FIXTURES / "sample_circuits.csv").read_bytes()
    assert client.post("/circuits/upload-csv", files={"file": ("c.csv", csv_bytes, "text/csv")}, headers=auth).status_code == 200

    ca_inv = json.loads((FIXTURES / "invoice_ca_carb_rack_a.json").read_text())
    raw = json.dumps({"realmId": REALM_A, "bill_id": "B1", "invoice_event": ca_inv}).encode()
    res = client.post(
        "/webhooks/qbo",
        content=raw,
        headers={"Content-Type": "application/json", "intuit-signature": compute_qbo_signature(raw, QBO_SECRET)},
    )
    assert res.status_code == 200
    clk = res.json()["results"][0]["clocks_opened"][0]
    clock_id = clk["clock_id"]
    token_v1 = clk["completion_token"]

    # 1. Revoke token -> GET/POST return 410 Gone
    assert client.post(f"/clocks/{clock_id}/revoke", headers=auth).status_code == 200
    assert client.get(f"/clocks/{token_v1}/complete").status_code == 410

    # 2. Rotate token -> old token 404, new token works
    rot = client.post(f"/clocks/{clock_id}/rotate-token", headers=auth)
    assert rot.status_code == 200
    token_v2 = rot.json()["completion_token"]
    assert client.get(f"/clocks/{token_v1}/complete").status_code == 404
    assert client.get(f"/clocks/{token_v2}/complete").status_code == 200

    # 3. Expire token in DB -> 410 Gone, then restore expiry
    with app.state.session_factory() as db:
        row = db.get(ComplianceClock, clock_id)
        assert row.completion_token_hash == hash_token(token_v2)
        row.token_expires_at = utcnow() - timedelta(minutes=5)
        db.commit()
    assert client.get(f"/clocks/{token_v2}/complete").status_code == 410

    with app.state.session_factory() as db:
        row = db.get(ComplianceClock, clock_id)
        row.token_expires_at = utcnow() + timedelta(days=7)
        db.commit()

    # 4. Single-use completion succeeds, immediate replay returns 409 Conflict
    payload = {
        "service_date": "2026-08-20",
        "technician_name": "J. Chen",
        "epa_608_cert_number": "EPA-608-UNIV-55109",
        "verification_test_method": "Electronic Ultrasonic",
        "verification_test_passed": True,
    }
    assert client.post(f"/clocks/{token_v2}/complete", json=payload).status_code == 200
    assert client.post(f"/clocks/{token_v2}/complete", json=payload).status_code == 409


def test_standalone_backfill_scanner_one_page_site(tmp_path: Path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'ui.db'}",
        vault_dir=str(tmp_path / "vault"),
    )
    client = TestClient(app)

    for path in ("/", "/tools/backfill-scanner"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert "Turn evidence into insight." in resp.text
        assert "$49 <span>/ site / month" in resp.text
        assert "Screening, not certification." in resp.text


def test_restricted_facility_cannot_update_other_facility(tmp_path: Path):
    registry = APIKeyRegistry(keys={
        "admin-demo": {"tenant_id": "tenant_a"},
        "restricted-demo": {"tenant_id": "tenant_a", "facilities": ["fac_tx_other"]},
    })
    client = TestClient(create_app(database_url=f"sqlite:///{tmp_path / 'scope.db'}", vault_dir=str(tmp_path / "vault"), api_key_registry=registry))
    csv_text = (FIXTURES / "sample_circuits.csv").read_text()
    header, first, *_ = csv_text.splitlines()
    original = header + "\n" + first + "\n"
    assert client.post("/circuits/upload-csv", files={"file": ("c.csv", original)}, headers={"X-API-Key": "admin-demo"}).status_code == 200
    altered = original.replace("fac_ca_oakland_04", "fac_tx_other")
    assert client.post("/circuits/upload-csv", files={"file": ("c.csv", altered)}, headers={"X-API-Key": "restricted-demo"}).status_code == 403


def test_archive_rejects_unsafe_identifiers(tmp_path: Path):
    import pytest
    vault = ImmutableVault(vault_dir=tmp_path / "vault")
    with pytest.raises(ValueError):
        vault.archive(b"example", "../outside", "invoice.pdf")
    with pytest.raises(ValueError):
        vault.read_bytes("../outside")
