"""FastAPI application for cfr84-gate: P0/P1/P2 Production-Hardened AP Compliance Gate, Billing & Backfill Scanner."""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import threading
import time
import uuid
from html import escape
from pathlib import Path
from fastapi.staticfiles import StaticFiles
from cfr84_gate.web_upload import parse_uploads
from datetime import date
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import and_, select, text
from sqlalchemy.orm import Session, sessionmaker

from cfr84_gate.ap_gate import (
    QBOClient,
    _get_clock_by_raw_token,
    _get_pending_event_by_baseline_token,
    complete_clock_by_token,
    confirm_baseline_by_token,
    ingest_inbound_email,
    parse_inbound_email_webhook,
    process_extracted_invoice,
    revoke_clock_token,
    rotate_clock_token,
)
from cfr84_gate.billing import StripeBillingClient, apply_stripe_webhook_event
from cfr84_gate.exporter import generate_audit_zip, generate_hawk_xlsx
from cfr84_gate.extractor import ImmutableVault, TieredVLMExtractor
from cfr84_gate.math_engine import (
    STATE_OVERRIDES,
    CircuitBaseline,
    compute_rolling_window_start,
    evaluate_addition,
    is_ald_required,
    lookup_refrigerant,
    validate_completeness,
)
from cfr84_gate.models import (
    Circuit,
    ComplianceClock,
    EventLedger,
    TenantSubscription,
    TenantWebhookBinding,
    create_session_factory,
)
from cfr84_gate.schemas import (
    BackfillScanRequest,
    BaselineConfirmationRequest,
    ClockCompletionRequest,
)
from cfr84_gate.security import (
    STATUTORY_VALIDATION_NOTICE,
    APIKeyRegistry,
    SlidingWindowRateLimiter,
    TenantContext,
    TokenExpiredError,
    TokenReplayError,
    TokenRevokedError,
    extract_bearer_or_api_key,
    resolve_trusted_webhook_binding,
    verify_inbound_email_webhook_request,
    verify_qbo_signature,
    verify_stripe_signature,
)


class WebhookBindingRequest(BaseModel):
    provider: str = Field(..., pattern=r"^(QBO_REALM|INBOUND_EMAIL)$")
    external_key: str = Field(..., min_length=2)
    facility_id: str = Field(..., min_length=1)


class CheckoutSessionRequest(BaseModel):
    site_quantity: int = Field(..., ge=1, le=5000)
    success_url: str = "https://cfr84-gate.app/billing/success"
    cancel_url: str = "https://cfr84-gate.app/billing/cancel"
    customer_email: Optional[str] = None


class MetricsRegistry:
    """Thread-safe Prometheus text-format operational metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counters: dict[str, int] = {
            "cfr84_http_requests_total": 0,
            "cfr84_ap_holds_total": 0,
            "cfr84_scanner_requests_total": 0,
            "cfr84_scanner_rate_limited_total": 0,
            "cfr84_scanner_oversized_total": 0,
        }

    def inc(self, name: str, delta: int = 1) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + delta

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [f"# TYPE {k} counter\n{k} {v}" for k, v in sorted(self.counters.items())]
        return "\n".join(lines) + "\n"


def create_app(
    database_url: Optional[str] = None,
    vault_dir: Optional[str] = None,
    extractor: Optional[TieredVLMExtractor] = None,
    vault: Optional[ImmutableVault] = None,
    qbo_client: Optional[QBOClient] = None,
    stripe_client: Optional[StripeBillingClient] = None,
    api_key_registry: Optional[APIKeyRegistry] = None,
    webhook_secrets: Optional[dict[str, str]] = None,
    require_webhook_signatures: Optional[bool] = None,
    scanner_rate_limit_per_min: Optional[int] = None,
    scanner_max_body_bytes: Optional[int] = None,
) -> FastAPI:
    app = FastAPI(
        title="cfr84-gate",
        version="2.2.0",
        description="Production-Hardened AP Refrigerant Compliance Gate, Billing & Free March 1, 2027 EPA HAWK Backfill Scanner",
    )

    session_factory: sessionmaker[Session] = create_session_factory(database_url)
    active_vault = vault or ImmutableVault.from_env(vault_dir)
    vlm_extractor = extractor or TieredVLMExtractor(vault=active_vault)
    active_qbo_client = qbo_client or QBOClient.from_env()
    active_stripe = stripe_client or StripeBillingClient.from_env()
    key_registry = api_key_registry or APIKeyRegistry()
    metrics = MetricsRegistry()

    rate_limit = (
        scanner_rate_limit_per_min
        if scanner_rate_limit_per_min is not None
        else int(os.getenv("CFR84_SCANNER_RATE_LIMIT_PER_MIN", "30"))
    )
    max_body = (
        scanner_max_body_bytes
        if scanner_max_body_bytes is not None
        else int(os.getenv("CFR84_SCANNER_MAX_BODY_BYTES", str(1024 * 1024)))
    )
    scanner_limiter = SlidingWindowRateLimiter(max_requests=rate_limit, window_seconds=60)

    secrets_map = (
        dict(webhook_secrets)
        if webhook_secrets is not None
        else {
            "qbo": os.getenv("QBO_WEBHOOK_VERIFIER_TOKEN", ""),
            "postmark": os.getenv("POSTMARK_WEBHOOK_SECRET", ""),
            "resend": os.getenv("RESEND_WEBHOOK_SECRET", ""),
            "ses": os.getenv("SES_WEBHOOK_SECRET", ""),
            "stripe": os.getenv("STRIPE_WEBHOOK_SECRET", ""),
        }
    )
    enforce_sigs = (
        require_webhook_signatures
        if require_webhook_signatures is not None
        else os.getenv("CFR84_REQUIRE_WEBHOOK_SIGNATURES", "true").strip().lower() in ("1", "true", "yes")
    )

    app.state.session_factory = session_factory
    app.state.vault = active_vault
    app.state.extractor = vlm_extractor
    app.state.qbo_client = active_qbo_client
    app.state.stripe_client = active_stripe
    app.state.api_key_registry = key_registry
    app.state.metrics = metrics

    @app.middleware("http")
    async def observability_middleware(request: Request, call_next):
        start = time.monotonic()
        metrics.inc("cfr84_http_requests_total")
        response = await call_next(request)
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)
        response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
        return response

    def get_session():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def require_tenant(raw_key: Optional[str] = Depends(extract_bearer_or_api_key)) -> TenantContext:
        return key_registry.authenticate(raw_key)

    # --- Operational Health & Monitoring ---

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "cfr84-gate",
            "version": "2.2.0",
            "r2_enabled": active_vault.r2_enabled,
            "qbo_live_enabled": active_qbo_client.is_live_configured,
            "stripe_live_enabled": active_stripe.is_live_configured,
        }

    @app.get("/health/ready")
    def health_ready(db: Session = Depends(get_session)) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        return {"status": "ready", "database": "connected"}

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(metrics.render_prometheus(), media_type="text/plain; version=0.0.4")

    # --- Standalone Free March 1, 2027 EPA HAWK Backfill Scanner ---

    web_dir = Path(__file__).parent / "web"
    app.mount("/static", StaticFiles(directory=web_dir), name="static")

    @app.get("/", response_class=HTMLResponse)
    @app.get("/tools/backfill-scanner", response_class=HTMLResponse)
    def standalone_backfill_scanner_page() -> HTMLResponse:
        return HTMLResponse((web_dir / "index.html").read_text(encoding="utf-8"), headers={"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})

    @app.post("/tools/backfill-scanner")
    async def backfill_scanner(request: Request) -> dict[str, Any]:
        """Rate-limited, size-capped, zero-login 12-month HVAC backfill risk scanner."""
        metrics.inc("cfr84_scanner_requests_total")
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = scanner_limiter.check(client_ip)
        if not allowed:
            metrics.inc("cfr84_scanner_rate_limited_total")
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded for free backfill scanner. Please retry shortly.",
                headers={"Retry-After": str(retry_after)},
            )

        raw_body = bytearray()
        async for chunk in request.stream():
            if len(raw_body) + len(chunk) > max_body:
                metrics.inc("cfr84_scanner_oversized_total")
                raise HTTPException(status_code=413, detail=f"Payload exceeds maximum allowed size of {max_body} bytes.")
            raw_body.extend(chunk)

        try:
            req = BackfillScanRequest.model_validate_json(raw_body)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid scanner payload.") from exc
        if len(req.circuits) > 200 or len(req.invoices) > 500:
            raise HTTPException(
                status_code=413,
                detail="Free scanner supports up to 200 circuits and 500 invoices per request.",
            )

        return evaluate_backfill(req)

    def evaluate_backfill(req: BackfillScanRequest) -> dict[str, Any]:
        circuit_map: dict[str, CircuitBaseline] = {}
        aliases = {}
        for c in req.circuits:
            for alias in (c.circuit_id.lower(), c.unit_identifier.lower()):
                if alias in aliases and aliases[alias] != c.circuit_id:
                    raise HTTPException(422, "Ambiguous circuit identifiers.")
                aliases[alias] = c.circuit_id
            try:
                ref = lookup_refrigerant(c.refrigerant)
            except KeyError as exc:
                raise HTTPException(422, "Unknown refrigerant code.") from exc
            baseline = CircuitBaseline(
                circuit_id=c.circuit_id,
                state_code=c.state_code.upper(),
                category=c.category,
                full_charge_lbs=c.full_charge_lbs,
                gwp_100=ref["gwp_100"],
                gwp_20=ref["gwp_20"],
                is_regulated_hfc=ref["is_regulated_hfc"],
                method=c.method_locked,
                needs_ipr_shutdown=c.needs_ipr_shutdown,
                is_ods_only=ref["is_ods_only"],
                install_date=c.install_date,
            )
            circuit_map[c.circuit_id.lower()] = baseline
            circuit_map[c.unit_identifier.lower()] = baseline

        defects_found: list[dict[str, Any]] = []
        history: dict[str, list[tuple[date, float, float]]] = {}
        last_followup: dict[str, date] = {}
        event_evaluations: list[dict[str, Any]] = []
        chronic_circuits: set[str] = set()

        sorted_invoices = sorted(req.invoices, key=lambda inv: inv.service_date or date.min)

        for inv in sorted_invoices:
            defects = validate_completeness(inv.model_dump(mode="json"))
            if defects:
                defects_found.append(
                    {
                        "invoice_number": inv.invoice_number,
                        "vendor_name": inv.vendor_name,
                        "defects": defects,
                    }
                )
                continue

            assert inv.service_date is not None
            for line in inv.line_events:
                ckt = circuit_map.get(line.raw_unit_identifier.lower())
                if not ckt:
                    defects_found.append({"invoice_number": inv.invoice_number, "vendor_name": inv.vendor_name, "defects": [f"No equipment baseline for {line.raw_unit_identifier}"]})
                    continue

                if line.event_type == "FOLLOWUP_VERIFICATION_TEST" and line.verification_test_passed:
                    last_followup[ckt.circuit_id] = inv.service_date
                    continue

                if line.event_type not in ("REFRIGERANT_ADDITION", "SEASONAL_VARIANCE_ADDITION"):
                    continue

                prior_list = history.setdefault(ckt.circuit_id, [])
                prior_date = prior_list[-1][0] if prior_list else None
                window_start, _ = compute_rolling_window_start(
                    inv.service_date, last_followup.get(ckt.circuit_id)
                )
                prior_window_lbs = [
                    max(raw - purged, 0.0)
                    for dt, raw, purged in prior_list
                    if dt >= window_start
                ]
                cy_raw = sum(raw for dt, raw, _ in prior_list if dt.year == inv.service_date.year)
                cy_purged = sum(purged for dt, _, purged in prior_list if dt.year == inv.service_date.year)

                lbs_this = float(line.lbs_added or 0.0)
                purged_this = float(line.lbs_purged_destroyed_98pct or 0.0)

                ann_ckt = CircuitBaseline(**{**ckt.__dict__, "method": "ANNUALIZING"})
                roll_ckt = CircuitBaseline(**{**ckt.__dict__, "method": "ROLLING_AVERAGE"})

                ann_res = evaluate_addition(
                    ckt=ann_ckt,
                    service_date=inv.service_date,
                    lbs_added=lbs_this,
                    prior_add_date=prior_date,
                    prior_window_lbs_list=prior_window_lbs,
                    cy_total_lbs_incl_this=cy_raw + lbs_this,
                    has_prior_pre2026_records=req.has_prior_pre2026_records,
                    event_type=line.event_type,
                    linked_seasonal_removal_id=line.linked_seasonal_removal_id,
                    lbs_purged_destroyed_98pct=purged_this,
                    cy_purged_destroyed_lbs_incl_this=cy_purged + purged_this,
                )
                roll_res = evaluate_addition(
                    ckt=roll_ckt,
                    service_date=inv.service_date,
                    lbs_added=lbs_this,
                    prior_add_date=prior_date,
                    prior_window_lbs_list=prior_window_lbs,
                    cy_total_lbs_incl_this=cy_raw + lbs_this,
                    has_prior_pre2026_records=req.has_prior_pre2026_records,
                    event_type=line.event_type,
                    linked_seasonal_removal_id=line.linked_seasonal_removal_id,
                    lbs_purged_destroyed_98pct=purged_this,
                    cy_purged_destroyed_lbs_incl_this=cy_purged + purged_this,
                )

                if not ann_res.get("calculation_skipped"):
                    prior_list.append((inv.service_date, lbs_this, purged_this))
                    if ann_res.get("chronic_125_flag"):
                        chronic_circuits.add(ckt.circuit_id)

                event_evaluations.append(
                    {
                        "invoice_number": inv.invoice_number,
                        "service_date": inv.service_date.isoformat(),
                        "circuit_id": ckt.circuit_id,
                        "annualizing": ann_res,
                        "rolling_average": roll_res,
                    }
                )

        return {
            "facility_id": req.facility_id,
            "invoices_scanned": len(req.invoices),
            "circuits_meta": [c.model_dump(mode="json") for c in req.circuits],
            "incomplete_invoices": defects_found,
            "chronic_leaker_circuits_125pct": sorted(chronic_circuits),
            "evaluations": event_evaluations,
            "validation_notice": STATUTORY_VALIDATION_NOTICE,
        }

    @app.post("/tools/backfill-scanner/sample")
    def scanner_sample(request: Request) -> dict[str, Any]:
        metrics.inc("cfr84_scanner_requests_total")
        allowed, retry_after = scanner_limiter.check(request.client.host if request.client else "unknown")
        if not allowed:
            metrics.inc("cfr84_scanner_rate_limited_total")
            raise HTTPException(429, "Rate limit exceeded.", headers={"Retry-After": str(retry_after)})
        sample = json.loads((web_dir / "sample.json").read_text(encoding="utf-8"))
        return {"stores": [evaluate_backfill(BackfillScanRequest.model_validate(group)) for group in sample]}

    @app.post("/tools/backfill-scanner/upload")
    async def scanner_upload(request: Request) -> dict[str, Any]:
        metrics.inc("cfr84_scanner_requests_total")
        allowed, retry_after = scanner_limiter.check(request.client.host if request.client else "unknown")
        if not allowed:
            metrics.inc("cfr84_scanner_rate_limited_total")
            raise HTTPException(429, "Rate limit exceeded.", headers={"Retry-After": str(retry_after)})
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > max_body:
                metrics.inc("cfr84_scanner_oversized_total")
                raise HTTPException(413, "Upload exceeds request size limit.")
            raw.extend(chunk)
        groups = await parse_uploads(request, bytes(raw))
        return {"stores": [evaluate_backfill(group) for group in groups]}

    # --- Authenticated, Tenant-Isolated Admin & Compliance Endpoints ---

    @app.post("/tenants/webhook-bindings")
    def register_webhook_binding(
        req: WebhookBindingRequest,
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        """Register a trusted server-side mapping from QBO realmId or intake email to tenant_id + facility_id."""
        tenant.assert_facility_access(req.facility_id)
        normalized = req.external_key.strip().lower() if req.provider == "INBOUND_EMAIL" else req.external_key.strip()
        existing = (
            db.execute(
                select(TenantWebhookBinding).where(
                    and_(
                        TenantWebhookBinding.provider == req.provider,
                        TenantWebhookBinding.external_key == normalized,
                    )
                )
            )
            .scalars()
            .first()
        )
        if existing:
            if existing.tenant_id != tenant.tenant_id:
                raise HTTPException(
                    status_code=403,
                    detail="This external webhook key is already bound to another tenant.",
                )
            tenant.assert_facility_access(existing.facility_id)
            existing.facility_id = req.facility_id
            existing.active = True
            db.commit()
            return {
                "status": "UPDATED",
                "binding_id": existing.binding_id,
                "provider": existing.provider,
                "external_key": existing.external_key,
                "tenant_id": existing.tenant_id,
                "facility_id": existing.facility_id,
            }

        binding = TenantWebhookBinding(
            binding_id=f"bnd_{uuid.uuid4().hex[:16]}",
            provider=req.provider,
            external_key=normalized,
            tenant_id=tenant.tenant_id,
            facility_id=req.facility_id,
            active=True,
        )
        db.add(binding)
        db.commit()
        return {
            "status": "CREATED",
            "binding_id": binding.binding_id,
            "provider": binding.provider,
            "external_key": binding.external_key,
            "tenant_id": binding.tenant_id,
            "facility_id": binding.facility_id,
        }

    @app.post("/circuits/upload-csv")
    async def upload_circuits_csv(
        file: UploadFile = File(...),
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        content = (await file.read()).decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(content))
        created = 0
        updated = 0

        for row in reader:
            facility_id = row["facility_id"].strip()
            tenant.assert_facility_access(facility_id)

            circuit_id = row["circuit_id"].strip()
            ref = lookup_refrigerant(row["refrigerant"].strip())
            install_dt = (
                date.fromisoformat(row["install_date"].strip())
                if row.get("install_date") and row["install_date"].strip()
                else None
            )
            full_charge_lbs = float(row["full_charge_lbs"])
            category = row["category"].strip().upper()
            state_code = row["state_code"].strip().upper()
            method_locked = (row.get("method_locked") or "ROLLING_AVERAGE").strip().upper()
            needs_shutdown = str(row.get("needs_ipr_shutdown", "false")).strip().lower() in (
                "1",
                "true",
                "yes",
            )

            baseline = CircuitBaseline(
                circuit_id=circuit_id,
                state_code=state_code,
                category=category,  # type: ignore[arg-type]
                full_charge_lbs=full_charge_lbs,
                gwp_100=ref["gwp_100"],
                gwp_20=ref["gwp_20"],
                is_regulated_hfc=ref["is_regulated_hfc"],
                method=method_locked,  # type: ignore[arg-type]
                needs_ipr_shutdown=needs_shutdown,
                is_ods_only=ref["is_ods_only"],
                install_date=install_dt,
            )

            existing = db.get(Circuit, circuit_id)
            if existing:
                if existing.tenant_id != tenant.tenant_id:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Circuit '{circuit_id}' belongs to a different tenant.",
                    )
                tenant.assert_facility_access(existing.facility_id)
                if existing.facility_id != facility_id:
                    raise HTTPException(status_code=409, detail="Circuit facility cannot be changed by CSV upload.")
                existing.full_charge_lbs = full_charge_lbs
                existing.full_charge_method = row["full_charge_method"].strip().upper()
                existing.refrigerant = ref["ashrae_code"]
                existing.gwp_100 = ref["gwp_100"]
                existing.gwp_20 = ref["gwp_20"]
                existing.ald_status = "REQUIRED" if is_ald_required(baseline) else "NOT_REQUIRED"
                updated += 1
            else:
                db.add(
                    Circuit(
                        circuit_id=circuit_id,
                        tenant_id=tenant.tenant_id,
                        facility_id=facility_id,
                        state_code=state_code,
                        unit_identifier=row["unit_identifier"].strip(),
                        model_number=(row.get("model_number") or "").strip() or None,
                        serial_number=(row.get("serial_number") or "").strip() or None,
                        category=category,
                        full_charge_lbs=full_charge_lbs,
                        full_charge_method=row["full_charge_method"].strip().upper(),
                        full_charge_revisions_json=[
                            {
                                "date": date.today().isoformat(),
                                "full_charge_lbs": full_charge_lbs,
                                "method": row["full_charge_method"].strip().upper(),
                                "source": "CSV_UPLOAD",
                            }
                        ],
                        refrigerant=ref["ashrae_code"],
                        gwp_100=ref["gwp_100"],
                        gwp_20=ref["gwp_20"],
                        is_regulated_hfc=ref["is_regulated_hfc"],
                        is_ods_only=ref["is_ods_only"],
                        install_date=install_dt,
                        method_locked=method_locked,
                        needs_ipr_shutdown=needs_shutdown,
                        ald_status="REQUIRED" if is_ald_required(baseline) else "NOT_REQUIRED",
                    )
                )
                created += 1

        db.commit()
        return {"status": "OK", "tenant_id": tenant.tenant_id, "created": created, "updated": updated}

    @app.post("/clocks/{clock_id}/revoke")
    def revoke_clock_endpoint(
        clock_id: str,
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        try:
            clock = db.get(ComplianceClock, clock_id)
            if clock is None or clock.tenant_id != tenant.tenant_id:
                raise LookupError("Clock not found.")
            tenant.assert_facility_access(clock.facility_id)
            return revoke_clock_token(session=db, tenant_id=tenant.tenant_id, clock_id=clock_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/clocks/{clock_id}/rotate-token")
    def rotate_clock_endpoint(
        clock_id: str,
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        try:
            clock = db.get(ComplianceClock, clock_id)
            if clock is None or clock.tenant_id != tenant.tenant_id:
                raise LookupError("Clock not found.")
            tenant.assert_facility_access(clock.facility_id)
            return rotate_clock_token(session=db, tenant_id=tenant.tenant_id, clock_id=clock_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except TokenReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/facilities/{facility_id}/verify-r2-retention")
    def verify_facility_r2_retention(
        facility_id: str,
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        """Live R2 HEAD verification for every archived evidence object belonging to this tenant's facility."""
        tenant.assert_facility_access(facility_id)
        circuits = (
            db.execute(
                select(Circuit).where(
                    and_(Circuit.tenant_id == tenant.tenant_id, Circuit.facility_id == facility_id)
                )
            )
            .scalars()
            .all()
        )
        min_years = 3
        for ckt in circuits:
            rule = STATE_OVERRIDES.get(ckt.state_code.upper())
            if rule and rule["retention_yrs"] > min_years:
                min_years = rule["retention_yrs"]

        events = (
            db.execute(
                select(EventLedger).where(
                    and_(EventLedger.tenant_id == tenant.tenant_id, EventLedger.facility_id == facility_id)
                )
            )
            .scalars()
            .all()
        )
        checks = [
            active_vault.verify_retention(
                r2_key=evt.r2_key,
                expected_sha256=evt.source_sha256,
                min_retention_years=min_years,
            )
            for evt in events
        ]
        all_verified = all(c["verified"] for c in checks) if checks else True
        return {
            "tenant_id": tenant.tenant_id,
            "facility_id": facility_id,
            "required_retention_years": min_years,
            "objects_checked": len(checks),
            "all_verified": all_verified,
            "results": checks,
        }

    @app.get("/facilities/{facility_id}/export-audit-zip")
    def export_audit_zip_endpoint(
        facility_id: str,
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> Response:
        tenant.assert_facility_access(facility_id)
        zip_bytes = generate_audit_zip(
            session=db, facility_id=facility_id, vault=active_vault, tenant_id=tenant.tenant_id
        )
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{facility_id}_audit_packet.zip"'
            },
        )

    @app.get("/facilities/{facility_id}/export-hawk-xlsx")
    def export_hawk_xlsx_endpoint(
        facility_id: str,
        reporting_year: int = 2026,
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> Response:
        tenant.assert_facility_access(facility_id)
        xlsx_bytes = generate_hawk_xlsx(
            session=db,
            facility_id=facility_id,
            reporting_year=reporting_year,
            tenant_id=tenant.tenant_id,
        )
        return Response(
            content=xlsx_bytes,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={
                "Content-Disposition": f'attachment; filename="{facility_id}_hawk_{reporting_year}.xlsx"'
            },
        )

    # --- $49/site/month Subscription Billing ---

    @app.post("/billing/checkout-session")
    def create_billing_checkout(
        req: CheckoutSessionRequest,
        tenant: TenantContext = Depends(require_tenant),
    ) -> dict[str, Any]:
        return active_stripe.create_checkout_session(
            tenant_id=tenant.tenant_id,
            site_quantity=req.site_quantity,
            success_url=req.success_url,
            cancel_url=req.cancel_url,
            customer_email=req.customer_email,
        )

    @app.get("/billing/status")
    def get_billing_status(
        tenant: TenantContext = Depends(require_tenant),
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        sub = db.get(TenantSubscription, tenant.tenant_id)
        if not sub:
            return {
                "tenant_id": tenant.tenant_id,
                "status": "NONE",
                "plan_code": "ap_gate_49_site_mo",
                "site_quantity": 0,
                "monthly_total_usd": 0.0,
            }
        return {
            "tenant_id": sub.tenant_id,
            "status": sub.status,
            "plan_code": sub.plan_code,
            "site_quantity": sub.site_quantity,
            "monthly_total_usd": (sub.site_quantity * sub.unit_price_cents) / 100.0,
            "current_period_end": sub.current_period_end.isoformat() if sub.current_period_end else None,
        }

    @app.post("/webhooks/stripe")
    async def stripe_webhook(
        request: Request,
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        stripe_secret = secrets_map.get("stripe", "")
        if stripe_secret or enforce_sigs:
            if not verify_stripe_signature(raw_body, request.headers.get("stripe-signature"), stripe_secret):
                raise HTTPException(status_code=401, detail="Invalid or missing Stripe-Signature header.")
        event = json.loads(raw_body.decode("utf-8"))
        return apply_stripe_webhook_event(db, event)

    # --- Signature-Verified, Server-Side-Bound Webhooks (Zero Caller-Supplied Tenant Spoofing) ---

    @app.post("/webhooks/inbound-email")
    async def inbound_email_webhook(
        request: Request,
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        verified_provider = verify_inbound_email_webhook_request(
            request=request,
            raw_body=raw_body,
            webhook_secrets=secrets_map,
            require_signatures=enforce_sigs,
        )
        payload = json.loads(raw_body.decode("utf-8"))
        parsed = parse_inbound_email_webhook(payload)
        binding = resolve_trusted_webhook_binding(
            session=db,
            provider="INBOUND_EMAIL",
            external_key=parsed.recipient_email,
        )
        result = ingest_inbound_email(
            session=db,
            payload=payload,
            extractor=vlm_extractor,
            tenant_id=binding.tenant_id,
            facility_id_override=binding.facility_id,
        )
        result["signature_verified_by"] = verified_provider
        return result

    @app.post("/webhooks/qbo")
    async def qbo_webhook(
        request: Request,
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        qbo_secret = secrets_map.get("qbo", "")
        if qbo_secret or enforce_sigs:
            sig = request.headers.get("intuit-signature")
            if not verify_qbo_signature(raw_body, sig, qbo_secret):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid or missing Intuit QuickBooks webhook signature (intuit-signature).",
                )

        payload = json.loads(raw_body.decode("utf-8"))
        realm_id = str(payload.get("realmId") or payload.get("realm_id") or "").strip()
        if not realm_id:
            raise HTTPException(status_code=400, detail="QBO webhook payload must include 'realmId'.")

        # Trusted server-side realmId -> tenant_id + facility_id lookup (ignores caller headers/tenant_id)
        binding = resolve_trusted_webhook_binding(
            session=db,
            provider="QBO_REALM",
            external_key=realm_id,
        )
        bill_id = str(payload.get("bill_id") or payload.get("id") or "qbo_bill_unknown")
        has_prior_pre2026 = bool(payload.get("has_prior_pre2026_records", False))

        if "attachment_base64" in payload:
            content = base64.b64decode(payload["attachment_base64"])
            filename = payload.get("filename", "qbo_bill.pdf")
            mime_type = payload.get("content_type", "application/pdf")
        elif "invoice_event" in payload:
            content = json.dumps(payload["invoice_event"]).encode("utf-8")
            filename = f"qbo_bill_{bill_id}.json"
            mime_type = "application/json"
        else:
            raise HTTPException(
                status_code=400,
                detail="QBO webhook payload must contain either 'attachment_base64' or 'invoice_event'.",
            )

        invoice, r2_key = vlm_extractor.extract_document(
            content=content,
            filename=filename,
            facility_id=binding.facility_id,
            mime_type=mime_type,
            tenant_id=binding.tenant_id,
        )
        res = process_extracted_invoice(
            session=db,
            facility_id=binding.facility_id,
            invoice=invoice,
            r2_key=r2_key,
            tenant_id=binding.tenant_id,
            has_prior_pre2026_records=has_prior_pre2026,
            qbo_bill_id=bill_id,
            qbo_realm_id=realm_id,
            qbo_client=active_qbo_client,
        )
        if res.get("status") == "HOLD_COMPLIANCE":
            metrics.inc("cfr84_ap_holds_total")
        return res

    # --- Hardened Atomic Single-Use Magic Links ---

    @app.get("/clocks/{token}/complete", response_class=HTMLResponse)
    def get_clock_completion_form(
        token: str,
        db: Session = Depends(get_session),
    ) -> HTMLResponse:
        try:
            clock = _get_clock_by_raw_token(db, token)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (TokenExpiredError, TokenRevokedError) as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except TokenReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        html = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Close Compliance Clock — cfr84-gate</title></head>
<body style="font-family:system-ui,sans-serif;max-width:560px;margin:2rem auto;padding:1rem;">
  <h2>40 CFR § 84.106 Zero-Login Clock Closure</h2>
  <p><strong>Clock:</strong> {escape(str(clock.clock_type))} | <strong>Circuit:</strong> {escape(str(clock.circuit_id))} | <strong>Due:</strong> {clock.due_date.isoformat()} | <strong>Status:</strong> {escape(str(clock.status))}</p>
  <form method="post" enctype="multipart/form-data" action="/clocks/{escape(str(token))}/complete">
    <label>Service Date: <input type="date" name="service_date" value="{date.today().isoformat()}" required></label><br><br>
    <label>Technician Name: <input type="text" name="technician_name" required></label><br><br>
    <label>EPA 608 Cert #: <input type="text" name="epa_608_cert_number" required></label><br><br>
    <label>Verification Test Method: <input type="text" name="verification_test_method" placeholder="Electronic Leak Detector / Standing Pressure"></label><br><br>
    <label>Result:
      <select name="verification_test_passed">
        <option value="true">PASS</option>
        <option value="false">FAIL</option>
      </select>
    </label><br><br>
    <label>Upload $0 Verification Ticket PDF (optional): <input type="file" name="ticket_file" accept=".pdf,.png,.jpg"></label><br><br>
    <button type="submit">Submit Compliance Closure</button>
  </form>
</body>
</html>"""
        return HTMLResponse(content=html, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    @app.post("/clocks/{token}/complete")
    async def post_clock_completion(
        token: str,
        request: Request,
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        content_type = request.headers.get("content-type", "")
        ticket_bytes: Optional[bytes] = None
        ticket_filename = "zero_dollar_verification_ticket.pdf"

        if "application/json" in content_type:
            body = await request.json()
            req = ClockCompletionRequest.model_validate(body)
        else:
            form = await request.form()
            passed_raw = form.get("verification_test_passed")
            passed_val: Optional[bool] = None
            if passed_raw is not None and str(passed_raw) != "":
                passed_val = str(passed_raw).lower() in ("true", "1", "yes", "pass")
            req = ClockCompletionRequest(
                service_date=date.fromisoformat(str(form["service_date"])),
                technician_name=str(form["technician_name"]),
                epa_608_cert_number=str(form["epa_608_cert_number"]),
                verification_test_method=str(form.get("verification_test_method") or "") or None,
                verification_test_passed=passed_val,
                leak_location_notes=str(form.get("leak_location_notes") or "") or None,
            )
            upload = form.get("ticket_file")
            if upload is not None and hasattr(upload, "read"):
                ticket_bytes = await upload.read()
                ticket_filename = getattr(upload, "filename", ticket_filename) or ticket_filename

        try:
            return complete_clock_by_token(
                session=db,
                token=token,
                req=req,
                vault=active_vault,
                ticket_bytes=ticket_bytes,
                ticket_filename=ticket_filename,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (TokenExpiredError, TokenRevokedError) as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except TokenReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/baseline/{token}/confirm", response_class=HTMLResponse)
    def get_baseline_confirmation_form(
        token: str,
        db: Session = Depends(get_session),
    ) -> HTMLResponse:
        try:
            pending = _get_pending_event_by_baseline_token(db, token)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (TokenExpiredError, TokenRevokedError) as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except TokenReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        html = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Confirm Circuit Full Charge — cfr84-gate</title></head>
<body style="font-family:system-ui,sans-serif;max-width:560px;margin:2rem auto;padding:1rem;">
  <h2>1-Click Circuit Baseline Confirmation (§ 84.106(l)(1))</h2>
  <p>Unrecognized unit on Invoice #{escape(str(pending.invoice_number))}: <strong>{escape(str(pending.raw_unit_identifier))}</strong></p>
  <form method="post" action="/baseline/{escape(str(token))}/confirm">
    <label>Unit Identifier: <input type="text" name="unit_identifier" value="{escape(str(pending.raw_unit_identifier))}" required></label><br><br>
    <label>State Code (2-letter): <input type="text" name="state_code" value="CA" maxlength="2" required></label><br><br>
    <label>Category:
      <select name="category">
        <option value="COMMERCIAL_REFRIGERATION">COMMERCIAL_REFRIGERATION</option>
        <option value="IPR">IPR</option>
        <option value="COMFORT_COOLING">COMFORT_COOLING</option>
        <option value="OTHER">OTHER</option>
      </select>
    </label><br><br>
    <label>Full Charge (lbs): <input type="number" step="0.1" name="full_charge_lbs" required></label><br><br>
    <label>Determination Method:
      <select name="full_charge_method">
        <option value="NAMEPLATE">NAMEPLATE</option>
        <option value="ENGINEERING_CALC">ENGINEERING_CALC</option>
        <option value="WEIGHED">WEIGHED</option>
        <option value="MIDPOINT">MIDPOINT</option>
      </select>
    </label><br><br>
    <label>Refrigerant: <input type="text" name="refrigerant" value="{escape(str(pending.refrigerant_ashrae_code or 'R-404A'))}" required></label><br><br>
    <button type="submit">Confirm Full Charge & Evaluate Invoice</button>
  </form>
</body>
</html>"""
        return HTMLResponse(content=html, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    @app.post("/baseline/{token}/confirm")
    async def post_baseline_confirmation(
        token: str,
        request: Request,
        db: Session = Depends(get_session),
    ) -> dict[str, Any]:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            req = BaselineConfirmationRequest.model_validate(await request.json())
        else:
            form = await request.form()
            req = BaselineConfirmationRequest(
                unit_identifier=str(form["unit_identifier"]),
                state_code=str(form["state_code"]),
                category=str(form["category"]),  # type: ignore[arg-type]
                full_charge_lbs=float(form["full_charge_lbs"]),
                full_charge_method=str(form["full_charge_method"]),  # type: ignore[arg-type]
                refrigerant=str(form["refrigerant"]),
                method_locked=str(form.get("method_locked") or "ROLLING_AVERAGE"),  # type: ignore[arg-type]
            )
        try:
            return confirm_baseline_by_token(session=db, token=token, req=req)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (TokenExpiredError, TokenRevokedError) as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except TokenReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return app


app = create_app()
