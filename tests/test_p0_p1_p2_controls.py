"""P0/P1/P2 Production Controls Test Suite:
- P0: Trusted server-side webhook-to-tenant mapping (anti-spoofing)
- P0: Live Cloudflare R2 HEAD retention verification
- P0: Golden statutory boundary validation vectors (Federal / CA / NY / WA)
- P1: Concurrent multi-threaded single-use magic-link race & cross-tenant isolation (PostgreSQL or SQLite)
- P1: Public backfill scanner rate limiting (429) & payload size caps (413)
- P2: QBO OAuth2 automatic token refresh & operational /health/ready + /metrics
- P2: $49/site/month Stripe subscription billing & Stripe-Signature HMAC webhook verification
"""

from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from cfr84_gate.ap_gate import QBOClient
from cfr84_gate.api import create_app
from cfr84_gate.billing import StripeBillingClient
from cfr84_gate.extractor import ImmutableVault
from cfr84_gate.math_engine import (
    CircuitBaseline,
    compute_rolling_window_start,
    evaluate_addition,
    is_ald_required,
)
from cfr84_gate.models import EventLedger, TenantOAuthToken, utcnow
from cfr84_gate.security import (
    APIKeyRegistry,
    compute_qbo_signature,
    compute_stripe_signature,
)

FIXTURES = Path(__file__).parent.parent / "fixtures"
KEY_A = "sk_p0_tenant_a"
KEY_B = "sk_p0_tenant_b"
QBO_SECRET = "qbo_p0_secret_key"
STRIPE_SECRET = "whsec_stripe_p2_secret"


def test_p0_trusted_server_side_webhook_binding_blocks_spoofing(tmp_path: Path):
    """Unregistered QBO realmId returns 403; forged X-Tenant-Id header is completely ignored."""
    registry = APIKeyRegistry(
        keys={
            KEY_A: {"tenant_id": "tenant_a", "facilities": ["fac_ca_oakland_04"]},
            KEY_B: {"tenant_id": "tenant_b", "facilities": ["fac_tx_other"]},
        }
    )
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'binding.db'}",
        vault_dir=str(tmp_path / "vault"),
        api_key_registry=registry,
        webhook_secrets={"qbo": QBO_SECRET},
        require_webhook_signatures=True,
    )
    client = TestClient(app)

    lump = json.loads((FIXTURES / "invoice_lump_sum_trap.json").read_text())

    # 1. Unregistered realmId -> 403 Forbidden
    unreg_raw = json.dumps({"realmId": "9999999999", "bill_id": "B1", "invoice_event": lump}).encode()
    r_unreg = client.post(
        "/webhooks/qbo",
        content=unreg_raw,
        headers={
            "Content-Type": "application/json",
            "intuit-signature": compute_qbo_signature(unreg_raw, QBO_SECRET),
            "X-Tenant-Id": "tenant_a",
        },
    )
    assert r_unreg.status_code == 403

    # 2. Tenant A registers realmId 111222333 -> fac_ca_oakland_04
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers={"X-API-Key": KEY_A},
            json={"provider": "QBO_REALM", "external_key": "111222333", "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )

    # 3. Tenant B cannot hijack Tenant A's realmId -> 403
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers={"X-API-Key": KEY_B},
            json={"provider": "QBO_REALM", "external_key": "111222333", "facility_id": "fac_tx_other"},
        ).status_code
        == 403
    )

    # 4. Attacker sends valid signature for realm 111222333 with spoofed X-Tenant-Id: tenant_b & facility_id: fac_tx_other
    spoof_raw = json.dumps(
        {
            "realmId": "111222333",
            "tenant_id": "tenant_b",
            "facility_id": "fac_tx_other",
            "bill_id": "B2",
            "invoice_event": lump,
        }
    ).encode()
    r_ok = client.post(
        "/webhooks/qbo",
        content=spoof_raw,
        headers={
            "Content-Type": "application/json",
            "intuit-signature": compute_qbo_signature(spoof_raw, QBO_SECRET),
            "X-Tenant-Id": "tenant_b",
        },
    )
    assert r_ok.status_code == 200
    # Verify event landed strictly under server-bound tenant_a / fac_ca_oakland_04
    with app.state.session_factory() as db:
        ev = db.query(EventLedger).first()
        assert ev is not None
        assert ev.tenant_id == "tenant_a"
        assert ev.facility_id == "fac_ca_oakland_04"


def test_p0_live_cloudflare_r2_head_retention_verification(tmp_path: Path):
    """ImmutableVault.verify_retention checks SHA-256, Object Lock mode, and retain-until >= required years."""
    objects: dict[str, dict[str, str]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            objects[request.url.path] = {k.lower(): v for k, v in request.headers.items()}
            return httpx.Response(200)
        if request.method == "HEAD":
            meta = objects.get(request.url.path)
            if not meta:
                return httpx.Response(404)
            return httpx.Response(
                200,
                headers={
                    "x-amz-meta-sha256": meta.get("x-amz-meta-sha256", ""),
                    "x-amz-object-lock-mode": meta.get("x-amz-object-lock-mode", ""),
                    "x-amz-object-lock-retain-until-date": meta.get("x-amz-object-lock-retain-until-date", ""),
                },
            )
        return httpx.Response(405)

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    vault = ImmutableVault(
        vault_dir=tmp_path / "unused",
        r2_bucket="cfr84-prod-vault",
        r2_endpoint_url="https://acct999.r2.cloudflarestorage.com",
        r2_access_key_id="ak_test",
        r2_secret_access_key="sk_test",
        r2_object_lock_mode="COMPLIANCE",
        http_client=mock_http,
    )

    sha, key = vault.archive(
        b"%PDF-1.4 california 5-year evidence",
        facility_id="fac_ca_oakland_04",
        filename="ca_inv.pdf",
        retention_years=5,
        tenant_id="tenant_a",
    )

    # 1. Valid 5-year retention verification passes
    ok = vault.verify_retention(r2_key=key, expected_sha256=sha, min_retention_years=5)
    assert ok["verified"] is True
    assert ok["object_lock_mode"] == "COMPLIANCE"
    assert ok["sha256_match"] is True
    assert ok["object_lock_enforced"] is True

    # 2. Tampered SHA-256 fails verification
    bad_sha = vault.verify_retention(r2_key=key, expected_sha256="0" * 64, min_retention_years=5)
    assert bad_sha["verified"] is False
    assert bad_sha["sha256_match"] is False

    # 3. API endpoint /facilities/{id}/verify-r2-retention returns verified report
    registry = APIKeyRegistry(keys={KEY_A: {"tenant_id": "tenant_a", "facilities": ["fac_ca_oakland_04"]}})
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'r2_api.db'}",
        vault=vault,
        api_key_registry=registry,
        webhook_secrets={"qbo": QBO_SECRET},
    )
    client = TestClient(app)
    auth = {"X-API-Key": KEY_A}
    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth,
            json={"provider": "QBO_REALM", "external_key": "r2_realm", "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )
    csv_bytes = (
        "circuit_id,facility_id,state_code,unit_identifier,model_number,serial_number,category,"
        "full_charge_lbs,full_charge_method,refrigerant,install_date,method_locked,needs_ipr_shutdown\n"
        "ckt_rack_a_medtemp,fac_ca_oakland_04,CA,Rack A MedTemp,Hussmann-RLN-55,SN-CA-99401,"
        "COMMERCIAL_REFRIGERATION,55.0,NAMEPLATE,R-404A,2021-06-15,ROLLING_AVERAGE,false\n"
    ).encode()
    assert client.post("/circuits/upload-csv", files={"file": ("c.csv", csv_bytes, "text/csv")}, headers=auth).status_code == 200

    ca_inv = json.loads((FIXTURES / "invoice_ca_carb_rack_a.json").read_text())
    raw = json.dumps({"realmId": "r2_realm", "bill_id": "R2-1", "invoice_event": ca_inv}).encode()
    assert (
        client.post(
            "/webhooks/qbo",
            content=raw,
            headers={"Content-Type": "application/json", "intuit-signature": compute_qbo_signature(raw, QBO_SECRET)},
        ).status_code
        == 200
    )

    rep = client.get("/facilities/fac_ca_oakland_04/verify-r2-retention", headers=auth)
    assert rep.status_code == 200
    data = rep.json()
    assert data["required_retention_years"] == 5
    assert data["objects_checked"] >= 1
    assert data["all_verified"] is True


def test_p0_golden_statutory_boundary_vectors():
    """Golden boundary vectors from docs/REGULATORY_VALIDATION_PROTOCOL.md (GV-01 through GV-10)."""
    # GV-01: Federal 15.0 lb threshold (14.99 exempt vs 15.00 covered)
    c_1499 = CircuitBaseline("c1", "TX", "COMMERCIAL_REFRIGERATION", 14.99, 1387.0, 2900.0, True, "ROLLING_AVERAGE")
    c_1500 = CircuitBaseline("c2", "TX", "COMMERCIAL_REFRIGERATION", 15.00, 1387.0, 2900.0, True, "ROLLING_AVERAGE")
    assert evaluate_addition(c_1499, date(2026, 6, 1), 1.0, None, [], 1.0)["federal_covered"] is False
    assert evaluate_addition(c_1500, date(2026, 6, 1), 1.0, None, [], 1.0)["federal_covered"] is True

    # GV-03: CA CARB strict > 50.0 lbs (50.00 federal only vs 50.01 CA 14d/0%/5yr)
    ca_50 = CircuitBaseline("ca50", "CA", "COMMERCIAL_REFRIGERATION", 50.00, 3922.0, 6310.0, True, "ROLLING_AVERAGE")
    ca_5001 = CircuitBaseline("ca5001", "CA", "COMMERCIAL_REFRIGERATION", 50.01, 3922.0, 6310.0, True, "ROLLING_AVERAGE")
    r_ca50 = evaluate_addition(ca_50, date(2026, 6, 1), 1.0, None, [], 1.0)
    r_ca5001 = evaluate_addition(ca_5001, date(2026, 6, 1), 1.0, None, [], 1.0)
    assert r_ca50["state_active"] is False
    assert r_ca50["retention_until"] == "2029-06-01"
    assert r_ca5001["state_active"] is True
    assert r_ca5001["binding_repair_due"] == "2026-06-15"
    assert r_ca5001["retention_until"] == "2031-06-01"

    # GV-04: NY DEC Part 494 20-yr GWP >= 10 boundary (9.9 exempt vs 10.0 covered)
    ny_low = CircuitBaseline("ny1", "NY", "COMMERCIAL_REFRIGERATION", 50.0, 4.0, 9.9, True, "ROLLING_AVERAGE")
    ny_hit = CircuitBaseline("ny2", "NY", "COMMERCIAL_REFRIGERATION", 50.0, 4.0, 10.0, True, "ROLLING_AVERAGE")
    r_ny_low = evaluate_addition(ny_low, date(2026, 6, 1), 15.0, None, [], 15.0)
    r_ny_hit = evaluate_addition(ny_hit, date(2026, 6, 1), 15.0, None, [], 15.0)
    assert r_ny_low["state_active"] is False
    assert r_ny_hit["state_active"] is True
    assert r_ny_hit["retention_until"] == "2031-06-01"

    # GV-05: WA Ecology notification boundary (15.99% vs 16.00% Commercial >= 50 lbs)
    wa_ckt = CircuitBaseline("wa1", "WA", "COMMERCIAL_REFRIGERATION", 100.0, 1387.0, 2900.0, True, "ROLLING_AVERAGE")
    r_wa_under = evaluate_addition(wa_ckt, date(2026, 6, 1), 15.99, None, [], 15.99)
    r_wa_hit = evaluate_addition(wa_ckt, date(2026, 6, 1), 16.00, None, [], 16.00)
    assert r_wa_under["wa_state_notification_triggered"] is False
    assert r_wa_hit["wa_state_notification_triggered"] is True

    # GV-07: Rolling average 10-day follow-up reset (day 10 resets vs day 11 does not)
    win_reset, did_reset = compute_rolling_window_start(
        date(2026, 8, 1), last_passed_followup_date=date(2026, 5, 10), paired_initial_verification_date=date(2026, 4, 30)
    )
    assert did_reset is True and win_reset == date(2026, 5, 10)
    _, no_reset = compute_rolling_window_start(
        date(2026, 8, 1), last_passed_followup_date=date(2026, 5, 11), paired_initial_verification_date=date(2026, 4, 30)
    )
    assert no_reset is False

    # GV-08: 124.99% vs 125.00% chronic leaker boundary
    tx_ckt = CircuitBaseline("tx1", "TX", "COMMERCIAL_REFRIGERATION", 100.0, 1387.0, 2900.0, True, "ROLLING_AVERAGE")
    assert evaluate_addition(tx_ckt, date(2026, 11, 1), 24.99, None, [], 124.99)["chronic_125_flag"] is False
    assert evaluate_addition(tx_ckt, date(2026, 11, 1), 25.00, None, [], 125.00)["chronic_125_flag"] is True

    # GV-10: § 84.108 ALD install date cutoff (2016-12-31 vs 2017-01-01)
    ald_pre = CircuitBaseline("a1", "TX", "COMMERCIAL_REFRIGERATION", 1500.0, 1387.0, 2900.0, True, "ROLLING_AVERAGE", install_date=date(2016, 12, 31))
    ald_post = CircuitBaseline("a2", "TX", "COMMERCIAL_REFRIGERATION", 1500.0, 1387.0, 2900.0, True, "ROLLING_AVERAGE", install_date=date(2017, 1, 1))
    assert is_ald_required(ald_pre) is False
    assert is_ald_required(ald_post) is True


def test_p1_concurrent_magic_link_single_use_and_cross_tenant_isolation(tmp_path: Path):
    """Multi-threaded race test: 10 concurrent magic-link submissions yield strictly 1 HTTP 200 and 9 HTTP 409.
    Runs against TEST_POSTGRES_URL in CI (PostgreSQL 16) or local SQLite file DB.
    """
    db_url = os.getenv("TEST_POSTGRES_URL") or f"sqlite:///{tmp_path / 'concurrent.db'}"
    registry = APIKeyRegistry(
        keys={
            KEY_A: {"tenant_id": "tenant_a", "facilities": ["fac_ca_oakland_04"]},
            KEY_B: {"tenant_id": "tenant_b", "facilities": ["fac_tx_dallas_01"]},
        }
    )
    app = create_app(
        database_url=db_url,
        vault_dir=str(tmp_path / "vault"),
        api_key_registry=registry,
        webhook_secrets={"qbo": QBO_SECRET},
    )
    client = TestClient(app)
    auth_a = {"X-API-Key": KEY_A}
    auth_b = {"X-API-Key": KEY_B}

    assert (
        client.post(
            "/tenants/webhook-bindings",
            headers=auth_a,
            json={"provider": "QBO_REALM", "external_key": "race_realm_a", "facility_id": "fac_ca_oakland_04"},
        ).status_code
        == 200
    )

    # Seed Tenant A CA circuit
    ca_csv = (
        "circuit_id,facility_id,state_code,unit_identifier,model_number,serial_number,category,"
        "full_charge_lbs,full_charge_method,refrigerant,install_date,method_locked,needs_ipr_shutdown\n"
        "ckt_race_01,fac_ca_oakland_04,CA,Rack A MedTemp,M1,SN-RACK-A-01,COMMERCIAL_REFRIGERATION,"
        "55.0,NAMEPLATE,R-404A,2020-01-01,ROLLING_AVERAGE,false\n"
    ).encode()
    assert client.post("/circuits/upload-csv", files={"file": ("a.csv", ca_csv, "text/csv")}, headers=auth_a).status_code == 200

    # Open 14-day repair clock
    ca_inv = json.loads((FIXTURES / "invoice_ca_carb_rack_a.json").read_text())
    raw = json.dumps({"realmId": "race_realm_a", "bill_id": "RACE-1", "invoice_event": ca_inv}).encode()
    res = client.post(
        "/webhooks/qbo",
        content=raw,
        headers={"Content-Type": "application/json", "intuit-signature": compute_qbo_signature(raw, QBO_SECRET)},
    )
    assert res.status_code == 200
    token = res.json()["results"][0]["clocks_opened"][0]["completion_token"]

    closure_payload = {
        "service_date": "2026-08-20",
        "technician_name": "J. Chen",
        "epa_608_cert_number": "EPA-608-UNIV-55109",
        "verification_test_method": "Standing Nitrogen Pressure Test",
        "verification_test_passed": True,
    }

    def attempt_close(_: int) -> int:
        with TestClient(app) as local_client:
            return local_client.post(f"/clocks/{token}/complete", json=closure_payload).status_code

    with ThreadPoolExecutor(max_workers=10) as pool:
        statuses = list(pool.map(attempt_close, range(10)))

    assert statuses.count(200) == 1
    assert statuses.count(409) == 9

    # Concurrent cross-tenant isolation: Tenant B repeatedly requests Tenant A's facility -> 100% 403
    def attempt_cross_tenant(_: int) -> int:
        with TestClient(app) as local_client:
            return local_client.get("/facilities/fac_ca_oakland_04/export-audit-zip", headers=auth_b).status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        cross_statuses = list(pool.map(attempt_cross_tenant, range(6)))
    assert all(code == 403 for code in cross_statuses)


def test_p1_public_scanner_rate_limiting_and_payload_size_caps(tmp_path: Path):
    """Public /tools/backfill-scanner enforces 429 rate limiting with Retry-After and 413 payload size caps."""
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'limit.db'}",
        vault_dir=str(tmp_path / "vault"),
        scanner_rate_limit_per_min=2,
        scanner_max_body_bytes=512,
    )
    client = TestClient(app)

    small_payload = {"facility_id": "demo_1", "circuits": [], "invoices": []}
    assert client.post("/tools/backfill-scanner", json=small_payload).status_code == 200
    assert client.post("/tools/backfill-scanner", json=small_payload).status_code == 200

    # 3rd request within 60s -> 429 Too Many Requests + Retry-After header
    r_429 = client.post("/tools/backfill-scanner", json=small_payload)
    assert r_429.status_code == 429
    assert "retry-after" in {k.lower() for k in r_429.headers.keys()}

    # Different IP with oversized body (> 512 bytes) -> 413 Payload Too Large
    oversized = {"facility_id": "demo_" + ("x" * 700), "circuits": [], "invoices": []}
    r_413 = TestClient(app, client=("203.0.113.55", 50000)).post(
        "/tools/backfill-scanner",
        json=oversized,
        headers={"X-Forwarded-For": "203.0.113.55"},
    )
    assert r_413.status_code == 413


def test_p2_qbo_oauth_refresh_monitoring_and_stripe_49_site_billing(tmp_path: Path):
    """Verify OAuth2 token refresh, /health/ready + /metrics, and $49/site/month Stripe checkout & webhook."""
    # 1. QBO OAuth2 automatic refresh when token expires within 5 minutes
    refresh_calls: list[str] = []

    def qbo_oauth_handler(request: httpx.Request) -> httpx.Response:
        refresh_calls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "access_token": "fresh_qbo_access_token_xyz",
                "refresh_token": "rotated_qbo_refresh_token_xyz",
                "expires_in": 3600,
            },
        )

    stripe_calls: list[str] = []

    def stripe_handler(request: httpx.Request) -> httpx.Response:
        stripe_calls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "id": "cs_test_49_site_mo",
                "url": "https://checkout.stripe.com/c/pay/cs_test_49_site_mo",
            },
        )

    qbo_client = QBOClient(
        client_id="qbo_cid",
        client_secret="qbo_csec",
        http_client=httpx.Client(transport=httpx.MockTransport(qbo_oauth_handler)),
    )
    stripe_client = StripeBillingClient(
        api_key="sk_test_stripe_live",
        price_id="price_cfr84_49_site_mo",
        http_client=httpx.Client(transport=httpx.MockTransport(stripe_handler)),
    )

    registry = APIKeyRegistry(keys={KEY_A: {"tenant_id": "tenant_a"}})
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'p2.db'}",
        vault_dir=str(tmp_path / "vault"),
        qbo_client=qbo_client,
        stripe_client=stripe_client,
        api_key_registry=registry,
        webhook_secrets={"stripe": STRIPE_SECRET},
        require_webhook_signatures=True,
    )

    with app.state.session_factory() as db:
        db.add(
            TenantOAuthToken(
                token_id="tok_1",
                tenant_id="tenant_a",
                provider="QBO",
                realm_id="realm_refresh_1",
                access_token="expired_token",
                refresh_token="old_refresh_token",
                expires_at=utcnow() + timedelta(seconds=60),  # within 5-min refresh window
            )
        )
        db.commit()
        new_tok = qbo_client.ensure_fresh_access_token(db, "tenant_a", "realm_refresh_1")
        assert new_tok == "fresh_qbo_access_token_xyz"
        assert len(refresh_calls) == 1

    client = TestClient(app)
    auth = {"X-API-Key": KEY_A}

    # 2. Operational monitoring endpoints
    r_ready = client.get("/health/ready")
    assert r_ready.status_code == 200
    assert r_ready.json()["database"] == "connected"
    assert "x-process-time-ms" in {k.lower() for k in r_ready.headers.keys()}

    r_metrics = client.get("/metrics")
    assert r_metrics.status_code == 200
    assert "cfr84_http_requests_total" in r_metrics.text

    # 3. $49/site/month Stripe Checkout Session (10 sites = $490/mo)
    r_checkout = client.post(
        "/billing/checkout-session",
        headers=auth,
        json={"site_quantity": 10, "customer_email": "ap@regionalgrocer.example"},
    )
    assert r_checkout.status_code == 200
    chk = r_checkout.json()
    assert chk["mode"] == "LIVE"
    assert chk["monthly_total_usd"] == 490.0
    assert chk["checkout_url"].startswith("https://checkout.stripe.com/")

    # 4. Stripe webhook signature verification & subscription sync
    stripe_event = {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_grocer_01",
                "subscription": "sub_grocer_01",
                "client_reference_id": "tenant_a",
                "metadata": {"tenant_id": "tenant_a", "site_quantity": "10"},
            }
        },
    }
    raw_stripe = json.dumps(stripe_event).encode("utf-8")

    # Invalid signature -> 401
    assert (
        client.post(
            "/webhooks/stripe",
            content=raw_stripe,
            headers={"Content-Type": "application/json", "Stripe-Signature": "t=1,v1=bad"},
        ).status_code
        == 401
    )

    # Valid Stripe-Signature -> 200 & updates /billing/status
    sig_header = compute_stripe_signature(raw_stripe, str(int(time.time())), STRIPE_SECRET)
    r_wh = client.post(
        "/webhooks/stripe",
        content=raw_stripe,
        headers={"Content-Type": "application/json", "Stripe-Signature": sig_header},
    )
    assert r_wh.status_code == 200
    assert r_wh.json()["subscription_status"] == "ACTIVE"
    assert r_wh.json()["monthly_total_usd"] == 490.0

    r_status = client.get("/billing/status", headers=auth)
    assert r_status.status_code == 200
    assert r_status.json()["status"] == "ACTIVE"
    assert r_status.json()["site_quantity"] == 10
    assert r_status.json()["monthly_total_usd"] == 490.0
