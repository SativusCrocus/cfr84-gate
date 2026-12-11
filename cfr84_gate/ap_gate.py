"""Headless Accounts Payable (AP) Compliance Gate: real QBO AP payment-hold enforcement, OAuth refresh & atomic magic links."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any, Optional

import httpx
from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from cfr84_gate.extractor import ImmutableVault, TieredVLMExtractor, is_hvac_document
from cfr84_gate.math_engine import (
    CircuitBaseline,
    add_years_safe,
    compute_rolling_window_start,
    evaluate_addition,
    is_ald_required,
    lookup_refrigerant,
    validate_completeness,
)
from cfr84_gate.models import Circuit, ComplianceClock, EventLedger, TenantOAuthToken, utcnow
from cfr84_gate.schemas import (
    BaselineConfirmationRequest,
    ClockCompletionRequest,
    ExtractedInvoiceEvent,
    ExtractedLineEvent,
)
from cfr84_gate.security import (
    TokenExpiredError,
    TokenReplayError,
    TokenRevokedError,
    hash_token,
    is_token_expired,
)

BASE_PUBLIC_URL = os.getenv("CFR84_BASE_URL", "https://gate.cfr84.local")
DEFAULT_CLOCK_TOKEN_TTL_HOURS = int(os.getenv("CFR84_CLOCK_TOKEN_TTL_HOURS", "336"))
DEFAULT_BASELINE_TOKEN_TTL_HOURS = int(os.getenv("CFR84_BASELINE_TOKEN_TTL_HOURS", "72"))
QBO_HOLD_SENTINEL_DUE_DATE = os.getenv("QBO_HOLD_SENTINEL_DUE_DATE", "2099-12-31")


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _new_token() -> str:
    return secrets.token_urlsafe(32)


@dataclass
class QBOClient:
    """Live QuickBooks Online REST v3 client enforcing real AP payment holds & OAuth2 token refresh.

    Payment-hold enforcement (not merely a PrivateNote):
      1. Routes Bill `APAccountRef` to a dedicated `Compliance Hold Clearing` AP liability sub-account
         (`hold_ap_account_id`), physically excluding the bill from standard AP check/ACH batch runs.
      2. Defers `DueDate` to `2099-12-31` so it never enters "Due Soon / Ready to Pay" AP aging queues.
      3. Preserves original `APAccountRef` and `DueDate` in structured metadata inside `PrivateNote`
         so `release_bill_hold()` restores the bill atomically once a compliant invoice is received.
    """

    access_token: Optional[str] = None
    realm_id: Optional[str] = None
    hold_ap_account_id: Optional[str] = None
    hold_ap_account_name: str = "Compliance Hold Clearing (AP)"
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    base_url: str = "https://quickbooks.api.intuit.com"
    oauth_token_url: str = "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer"
    minor_version: str = "73"
    http_client: Optional[httpx.Client] = None

    @classmethod
    def from_env(cls, http_client: Optional[httpx.Client] = None) -> "QBOClient":
        return cls(
            access_token=os.getenv("QBO_ACCESS_TOKEN"),
            realm_id=os.getenv("QBO_REALM_ID"),
            hold_ap_account_id=os.getenv("QBO_HOLD_AP_ACCOUNT_ID"),
            hold_ap_account_name=os.getenv("QBO_HOLD_AP_ACCOUNT_NAME", "Compliance Hold Clearing (AP)"),
            client_id=os.getenv("QBO_CLIENT_ID"),
            client_secret=os.getenv("QBO_CLIENT_SECRET"),
            base_url=os.getenv("QBO_BASE_URL", "https://quickbooks.api.intuit.com"),
            http_client=http_client,
        )

    @property
    def is_live_configured(self) -> bool:
        return bool(self.access_token and self.realm_id)

    def ensure_fresh_access_token(
        self,
        session: Optional[Session],
        tenant_id: str,
        realm_id: str,
    ) -> Optional[str]:
        """Return valid OAuth2 access_token, refreshing via Intuit OAuth2 endpoint if expiring within 5 minutes."""
        if session is not None:
            tok = (
                session.execute(
                    select(TenantOAuthToken).where(
                        and_(
                            TenantOAuthToken.tenant_id == tenant_id,
                            TenantOAuthToken.provider == "QBO",
                            TenantOAuthToken.realm_id == realm_id,
                        )
                    )
                )
                .scalars()
                .first()
            )
            if tok:
                exp = tok.expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=utcnow().tzinfo)
                if exp > utcnow() + timedelta(minutes=5):
                    return tok.access_token
                # Refresh expired/expiring token via Intuit OAuth2
                if self.client_id and self.client_secret:
                    client = self.http_client or httpx.Client(timeout=15.0)
                    close_after = self.http_client is None
                    try:
                        resp = client.post(
                            self.oauth_token_url,
                            auth=(self.client_id, self.client_secret),
                            data={
                                "grant_type": "refresh_token",
                                "refresh_token": tok.refresh_token,
                            },
                            headers={"Accept": "application/json"},
                        )
                        resp.raise_for_status()
                        data = resp.json()
                        tok.access_token = data["access_token"]
                        if data.get("refresh_token"):
                            tok.refresh_token = data["refresh_token"]
                        tok.expires_at = utcnow() + timedelta(seconds=int(data.get("expires_in", 3600)))
                        tok.updated_at = utcnow()
                        session.commit()
                        return tok.access_token
                    finally:
                        if close_after:
                            client.close()
                return tok.access_token
        return self.access_token if realm_id == self.realm_id and tenant_id == "default" else None

    def hold_bill(
        self,
        bill_id: str,
        invoice_number: str,
        defects: list[str],
        realm_id: Optional[str] = None,
        session: Optional[Session] = None,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Enforce real AP payment hold in QuickBooks Online (APAccountRef quarantine + DueDate deferral + PrivateNote)."""
        effective_realm = realm_id or self.realm_id
        token = (
            self.ensure_fresh_access_token(session, tenant_id, effective_realm)
            if effective_realm
            else self.access_token
        )
        hold_note = (
            f"[HOLD_COMPLIANCE 40 CFR 84.106(l)(2)] Invoice #{invoice_number}: "
            + "; ".join(defects)
        )

        if not token or not effective_realm:
            return {
                "qbo_action": "HOLD_COMPLIANCE_DRY_RUN",
                "executed_live": False,
                "payment_hold_enforced": False,
                "bill_id": bill_id,
                "target_ap_account_id": self.hold_ap_account_id,
                "deferred_due_date": QBO_HOLD_SENTINEL_DUE_DATE,
                "private_note": hold_note,
                "ap_status": "ON_HOLD",
            }

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        base = self.base_url.rstrip("/")
        get_url = f"{base}/v3/company/{effective_realm}/bill/{bill_id}?minorversion={self.minor_version}"
        post_url = f"{base}/v3/company/{effective_realm}/bill?minorversion={self.minor_version}"

        client = self.http_client or httpx.Client(timeout=15.0)
        close_after = self.http_client is None
        try:
            get_resp = client.get(get_url, headers=headers)
            get_resp.raise_for_status()
            bill_obj = get_resp.json().get("Bill", {})
            sync_token = str(bill_obj.get("SyncToken", "0"))
            orig_due_date = bill_obj.get("DueDate")
            orig_ap_ref = bill_obj.get("APAccountRef")
            existing_note = (bill_obj.get("PrivateNote") or "").strip()

            restore_meta = json.dumps(
                {"orig_due_date": orig_due_date, "orig_ap_account_ref": orig_ap_ref}
            )
            combined_note = f"{hold_note} | RESTORE_META={restore_meta}"
            if existing_note:
                combined_note = f"{combined_note}\n{existing_note}"

            sparse_payload: dict[str, Any] = {
                "Id": str(bill_id),
                "SyncToken": sync_token,
                "sparse": True,
                "DueDate": QBO_HOLD_SENTINEL_DUE_DATE,
                "PrivateNote": combined_note[:4000],
            }
            if self.hold_ap_account_id:
                sparse_payload["APAccountRef"] = {
                    "value": self.hold_ap_account_id,
                    "name": self.hold_ap_account_name,
                }

            post_resp = client.post(post_url, headers=headers, json=sparse_payload)
            post_resp.raise_for_status()
            updated_bill = post_resp.json().get("Bill", {})
            return {
                "qbo_action": "PAYMENT_HOLD_ENFORCED",
                "executed_live": True,
                "payment_hold_enforced": True,
                "realm_id": effective_realm,
                "bill_id": str(bill_id),
                "sync_token_before": sync_token,
                "sync_token_after": str(updated_bill.get("SyncToken", sync_token)),
                "original_due_date": orig_due_date,
                "deferred_due_date": QBO_HOLD_SENTINEL_DUE_DATE,
                "quarantine_ap_account_id": self.hold_ap_account_id,
                "private_note": sparse_payload["PrivateNote"],
                "ap_status": "QUARANTINED_ON_HOLD",
                "http_status": post_resp.status_code,
            }
        finally:
            if close_after:
                client.close()

    def release_bill_hold(
        self,
        bill_id: str,
        realm_id: Optional[str] = None,
        session: Optional[Session] = None,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Restore original APAccountRef and DueDate after a contractor submits a compliant invoice."""
        effective_realm = realm_id or self.realm_id
        token = (
            self.ensure_fresh_access_token(session, tenant_id, effective_realm)
            if effective_realm
            else self.access_token
        )
        if not token or not effective_realm:
            return {"qbo_action": "RELEASE_HOLD_DRY_RUN", "bill_id": bill_id}

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        base = self.base_url.rstrip("/")
        get_url = f"{base}/v3/company/{effective_realm}/bill/{bill_id}?minorversion={self.minor_version}"
        post_url = f"{base}/v3/company/{effective_realm}/bill?minorversion={self.minor_version}"

        client = self.http_client or httpx.Client(timeout=15.0)
        close_after = self.http_client is None
        try:
            get_resp = client.get(get_url, headers=headers)
            get_resp.raise_for_status()
            bill_obj = get_resp.json().get("Bill", {})
            sync_token = str(bill_obj.get("SyncToken", "0"))
            note = bill_obj.get("PrivateNote") or ""
            orig_due = None
            orig_ap = None
            marker = "RESTORE_META="
            idx = note.find(marker)
            if idx != -1:
                meta, _ = json.JSONDecoder().raw_decode(note[idx + len(marker):])
                orig_due = meta.get("orig_due_date")
                orig_ap = meta.get("orig_ap_account_ref")

            sparse_payload: dict[str, Any] = {
                "Id": str(bill_id),
                "SyncToken": sync_token,
                "sparse": True,
                "PrivateNote": f"[COMPLIANCE_CLEARED 40 CFR 84.106] Hold released.",
            }
            if orig_due:
                sparse_payload["DueDate"] = orig_due
            if orig_ap:
                sparse_payload["APAccountRef"] = orig_ap

            post_resp = client.post(post_url, headers=headers, json=sparse_payload)
            post_resp.raise_for_status()
            return {
                "qbo_action": "PAYMENT_HOLD_RELEASED",
                "bill_id": str(bill_id),
                "restored_due_date": orig_due,
                "restored_ap_account_ref": orig_ap,
                "http_status": post_resp.status_code,
            }
        finally:
            if close_after:
                client.close()


@dataclass
class InboundAttachment:
    filename: str
    content_type: str
    content: bytes


@dataclass
class ParsedInboundEmail:
    provider: str
    facility_id: str
    sender_email: str
    recipient_email: str
    subject: str
    text_body: str
    attachments: list[InboundAttachment] = field(default_factory=list)


def extract_facility_id_from_recipient(recipient: str) -> str:
    match = re.search(r"(?:site[-_+]|fac[-_+])?([A-Za-z0-9_.-]+)@", recipient.strip())
    if not match:
        return "default_facility"
    local_part = match.group(1)
    if local_part.lower().startswith("site-"):
        return local_part[5:]
    return local_part


def parse_inbound_email_webhook(payload: dict[str, Any]) -> ParsedInboundEmail:
    if "FromFull" in payload or "MessageStream" in payload or ("Attachments" in payload and "From" in payload):
        sender = (payload.get("FromFull") or {}).get("Email") or payload.get("From", "")
        recipient = payload.get("OriginalRecipient") or payload.get("To", "")
        facility_id = extract_facility_id_from_recipient(recipient)
        attachments: list[InboundAttachment] = []
        for att in payload.get("Attachments", []):
            raw_b64 = att.get("Content", "")
            content = base64.b64decode(raw_b64) if raw_b64 else b""
            attachments.append(
                InboundAttachment(
                    filename=att.get("Name", "invoice.pdf"),
                    content_type=att.get("ContentType", "application/pdf"),
                    content=content,
                )
            )
        return ParsedInboundEmail(
            provider="POSTMARK",
            facility_id=facility_id,
            sender_email=sender,
            recipient_email=recipient,
            subject=payload.get("Subject", ""),
            text_body=payload.get("TextBody", ""),
            attachments=attachments,
        )

    if payload.get("type") == "email.received" or ("data" in payload and isinstance(payload["data"], dict)):
        data = payload.get("data", payload)
        to_val = data.get("to", [""])
        recipient = to_val[0] if isinstance(to_val, list) and to_val else str(to_val)
        facility_id = extract_facility_id_from_recipient(recipient)
        attachments = []
        for att in data.get("attachments", []):
            raw_b64 = att.get("content", "")
            content = base64.b64decode(raw_b64) if raw_b64 else b""
            attachments.append(
                InboundAttachment(
                    filename=att.get("filename", "invoice.pdf"),
                    content_type=att.get("content_type", "application/pdf"),
                    content=content,
                )
            )
        return ParsedInboundEmail(
            provider="RESEND",
            facility_id=facility_id,
            sender_email=data.get("from", ""),
            recipient_email=recipient,
            subject=data.get("subject", ""),
            text_body=data.get("text", ""),
            attachments=attachments,
        )

    mail = payload.get("mail", {})
    destinations = mail.get("destination") or [payload.get("to", "site-default@ingest.local")]
    recipient = destinations[0]
    headers = mail.get("commonHeaders", {})
    facility_id = extract_facility_id_from_recipient(recipient)
    attachments = []
    for att in payload.get("attachments", []):
        raw_b64 = att.get("content_base64") or att.get("content", "")
        content = base64.b64decode(raw_b64) if raw_b64 else b""
        attachments.append(
            InboundAttachment(
                filename=att.get("filename", "invoice.pdf"),
                content_type=att.get("content_type", "application/pdf"),
                content=content,
            )
        )
    return ParsedInboundEmail(
        provider="SES",
        facility_id=facility_id,
        sender_email=mail.get("source") or payload.get("from", ""),
        recipient_email=recipient,
        subject=headers.get("subject") or payload.get("subject", ""),
        text_body=payload.get("text", ""),
        attachments=attachments,
    )


def build_vendor_bounce_back_email(
    vendor_name: str,
    vendor_email: Optional[str],
    invoice_number: str,
    defects: list[str],
    base_url: str = BASE_PUBLIC_URL,
) -> dict[str, Any]:
    bullet_lines = "\n".join(f"  - {d}" for d in defects)
    subject = f"ACTION REQUIRED: Invoice #{invoice_number} placed on 40 CFR § 84.106 compliance hold"
    body = (
        f"Hello {vendor_name} Billing Team,\n\n"
        f"Invoice #{invoice_number} has been placed on automated Accounts Payable compliance hold "
        f"under 40 CFR § 84.106(l)(2) (EPA AIM Act Subpart C).\n\n"
        f"Missing or non-compliant items preventing payment approval:\n"
        f"{bullet_lines}\n\n"
        f"Please reply to this email with a corrected itemized invoice (or use our free compliant "
        f"invoice template at {base_url}/tools/backfill-scanner) to release payment hold immediately.\n\n"
        f"— Automated AP Refrigerant Compliance Gate (cfr84-gate)"
    )
    return {
        "to": vendor_email or "billing@contractor.invalid",
        "subject": subject,
        "text": body,
        "status": "QUEUED_DRY_RUN",
    }


def send_email_via_resend(email_payload: dict[str, Any]) -> dict[str, Any]:
    api_key = os.getenv("RESEND_API_KEY")
    if not api_key:
        return email_payload
    from_addr = os.getenv("CFR84_FROM_EMAIL", "compliance@cfr84-gate.local")
    resp = httpx.post(
        "https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {api_key}"},
        json={
            "from": from_addr,
            "to": [email_payload["to"]],
            "subject": email_payload["subject"],
            "text": email_payload["text"],
        },
        timeout=10.0,
    )
    result = dict(email_payload)
    result["status"] = "SENT" if resp.is_success else f"ERROR_{resp.status_code}"
    return result


def _circuit_to_baseline(ckt: Circuit) -> CircuitBaseline:
    return CircuitBaseline(
        circuit_id=ckt.circuit_id,
        state_code=ckt.state_code,
        category=ckt.category,  # type: ignore[arg-type]
        full_charge_lbs=ckt.full_charge_lbs,
        gwp_100=ckt.gwp_100,
        gwp_20=ckt.gwp_20,
        is_regulated_hfc=ckt.is_regulated_hfc,
        method=ckt.method_locked,  # type: ignore[arg-type]
        needs_ipr_shutdown=ckt.needs_ipr_shutdown,
        is_ods_only=ckt.is_ods_only,
        install_date=ckt.install_date,
    )


def resolve_circuit(
    session: Session,
    tenant_id: str,
    facility_id: str,
    raw_unit_identifier: str,
    serial_number: Optional[str] = None,
) -> Optional[Circuit]:
    conditions = [
        Circuit.circuit_id == raw_unit_identifier,
        Circuit.unit_identifier.ilike(raw_unit_identifier.strip()),
    ]
    if serial_number:
        conditions.append(Circuit.serial_number == serial_number.strip())

    stmt = select(Circuit).where(
        and_(
            Circuit.tenant_id == tenant_id,
            Circuit.facility_id == facility_id,
            or_(*conditions),
        )
    )
    return session.execute(stmt).scalars().first()


def _open_clock(
    session: Session,
    tenant_id: str,
    facility_id: str,
    circuit_id: str,
    trigger_event_id: str,
    clock_type: str,
    due_date: date,
    base_url: str = BASE_PUBLIC_URL,
    token_ttl_hours: int = DEFAULT_CLOCK_TOKEN_TTL_HOURS,
) -> dict[str, Any]:
    raw_token = _new_token()
    expires_at = utcnow() + timedelta(hours=token_ttl_hours)
    clock = ComplianceClock(
        clock_id=_new_id("clk"),
        tenant_id=tenant_id,
        facility_id=facility_id,
        circuit_id=circuit_id,
        trigger_event_id=trigger_event_id,
        clock_type=clock_type,
        due_date=due_date,
        status="OPEN",
        completion_token_hash=hash_token(raw_token),
        token_expires_at=expires_at,
    )
    session.add(clock)
    return {
        "clock_id": clock.clock_id,
        "clock_type": clock_type,
        "due_date": due_date.isoformat(),
        "completion_token": raw_token,
        "token_expires_at": expires_at.isoformat(),
        "magic_link": f"{base_url}/clocks/{raw_token}/complete",
    }


def _evaluate_and_commit_line(
    session: Session,
    tenant_id: str,
    facility_id: str,
    circuit: Circuit,
    invoice: ExtractedInvoiceEvent,
    line: ExtractedLineEvent,
    r2_key: str,
    has_prior_pre2026_records: bool = False,
    base_url: str = BASE_PUBLIC_URL,
) -> dict[str, Any]:
    service_date = invoice.service_date
    assert service_date is not None
    baseline = _circuit_to_baseline(circuit)
    event_id = _new_id("evt")
    opened_clocks: list[dict[str, Any]] = []
    calc_snapshot: dict[str, Any] = {}

    if line.event_type in ("REFRIGERANT_ADDITION", "SEASONAL_VARIANCE_ADDITION"):
        prior_add_rows = (
            session.execute(
                select(EventLedger)
                .where(
                    and_(
                        EventLedger.tenant_id == tenant_id,
                        EventLedger.circuit_id == circuit.circuit_id,
                        EventLedger.status == "COMMITTED",
                        EventLedger.event_type.in_(["REFRIGERANT_ADDITION", "SEASONAL_VARIANCE_ADDITION"]),
                        EventLedger.service_date <= service_date,
                    )
                )
                .order_by(EventLedger.service_date.asc(), EventLedger.created_at.asc())
            )
            .scalars()
            .all()
        )

        countable_prior = [
            r
            for r in prior_add_rows
            if not (r.event_type == "SEASONAL_VARIANCE_ADDITION" and r.linked_seasonal_removal_id)
        ]

        prior_add_date = countable_prior[-1].service_date if countable_prior else None

        followup_rows = (
            session.execute(
                select(EventLedger)
                .where(
                    and_(
                        EventLedger.tenant_id == tenant_id,
                        EventLedger.circuit_id == circuit.circuit_id,
                        EventLedger.status == "COMMITTED",
                        EventLedger.event_type == "FOLLOWUP_VERIFICATION_TEST",
                        EventLedger.verification_passed.is_(True),
                        EventLedger.service_date <= service_date,
                    )
                )
                .order_by(EventLedger.service_date.desc())
            )
            .scalars()
            .all()
        )
        last_followup = followup_rows[0] if followup_rows else None
        paired_initial_date: Optional[date] = None
        if last_followup and last_followup.service_date:
            init_row = (
                session.execute(
                    select(EventLedger)
                    .where(
                        and_(
                            EventLedger.tenant_id == tenant_id,
                            EventLedger.circuit_id == circuit.circuit_id,
                            EventLedger.status == "COMMITTED",
                            EventLedger.event_type == "INITIAL_VERIFICATION_TEST",
                            EventLedger.verification_passed.is_(True),
                            EventLedger.service_date <= last_followup.service_date,
                        )
                    )
                    .order_by(EventLedger.service_date.desc())
                )
                .scalars()
                .first()
            )
            if init_row:
                paired_initial_date = init_row.service_date

        window_start, was_reset = compute_rolling_window_start(
            service_date=service_date,
            last_passed_followup_date=last_followup.service_date if last_followup else None,
            paired_initial_verification_date=paired_initial_date,
        )

        prior_window_lbs: list[float] = []
        for row in countable_prior:
            if row.service_date and row.service_date >= window_start:
                net_prior = max((row.lbs_added or 0.0) - (row.lbs_purged_98pct or 0.0), 0.0)
                prior_window_lbs.append(net_prior)

        cy_raw_prior = sum(
            (r.lbs_added or 0.0)
            for r in countable_prior
            if r.service_date and r.service_date.year == service_date.year
        )
        cy_purged_prior = sum(
            (r.lbs_purged_98pct or 0.0)
            for r in countable_prior
            if r.service_date and r.service_date.year == service_date.year
        )

        lbs_this = float(line.lbs_added or 0.0)
        purged_this = float(line.lbs_purged_destroyed_98pct or 0.0)

        calc_snapshot = evaluate_addition(
            ckt=baseline,
            service_date=service_date,
            lbs_added=lbs_this,
            prior_add_date=prior_add_date,
            prior_window_lbs_list=prior_window_lbs,
            cy_total_lbs_incl_this=cy_raw_prior + lbs_this,
            has_prior_pre2026_records=has_prior_pre2026_records,
            event_type=line.event_type,
            linked_seasonal_removal_id=line.linked_seasonal_removal_id,
            lbs_purged_destroyed_98pct=purged_this,
            cy_purged_destroyed_lbs_incl_this=cy_purged_prior + purged_this,
        )
        calc_snapshot["lookback_window_start"] = window_start.isoformat()
        calc_snapshot["window_reset_by_followup_test_id"] = (
            last_followup.event_id if (was_reset and last_followup) else None
        )

    ledger_row = EventLedger(
        event_id=event_id,
        tenant_id=tenant_id,
        facility_id=facility_id,
        circuit_id=circuit.circuit_id,
        source_sha256=invoice.source_sha256,
        r2_key=r2_key,
        vendor_name=invoice.vendor_name,
        vendor_email=invoice.vendor_email,
        invoice_number=invoice.invoice_number,
        invoice_date=invoice.invoice_date,
        service_date=service_date,
        event_type=line.event_type,
        status="COMMITTED",
        raw_unit_identifier=line.raw_unit_identifier,
        refrigerant_ashrae_code=line.refrigerant_ashrae_code or circuit.refrigerant,
        lbs_added=line.lbs_added,
        lbs_recovered=line.lbs_recovered,
        lbs_purged_98pct=line.lbs_purged_destroyed_98pct,
        linked_seasonal_removal_id=line.linked_seasonal_removal_id,
        technician_name=invoice.technician_name,
        epa_608_cert=invoice.epa_608_cert_number,
        verification_method=line.verification_test_method,
        verification_passed=line.verification_test_passed,
        leak_location_notes=line.leak_location_notes,
        defects_json=[],
        calc_snapshot_json=calc_snapshot,
    )
    session.add(ledger_row)
    session.flush()

    if line.event_type in ("REFRIGERANT_ADDITION", "SEASONAL_VARIANCE_ADDITION") and not calc_snapshot.get(
        "calculation_skipped", False
    ):
        binding_due_str = calc_snapshot.get("binding_repair_due")
        if binding_due_str:
            binding_due = date.fromisoformat(binding_due_str)
            days_window = (binding_due - service_date).days
            if days_window <= 14:
                clock_type = "REPAIR_14D"
            elif days_window <= 30:
                clock_type = "REPAIR_30D"
            else:
                clock_type = "REPAIR_120D"
            opened_clocks.append(
                _open_clock(
                    session, tenant_id, facility_id, circuit.circuit_id, event_id, clock_type, binding_due, base_url
                )
            )

        cadence = calc_snapshot.get("inspection_cadence")
        if cadence == "QUARTERLY":
            opened_clocks.append(
                _open_clock(
                    session,
                    tenant_id,
                    facility_id,
                    circuit.circuit_id,
                    event_id,
                    "QUARTERLY_INSPECTION",
                    service_date + timedelta(days=90),
                    base_url,
                )
            )
        elif cadence == "ANNUAL":
            opened_clocks.append(
                _open_clock(
                    session,
                    tenant_id,
                    facility_id,
                    circuit.circuit_id,
                    event_id,
                    "ANNUAL_INSPECTION",
                    add_years_safe(service_date, 1),
                    base_url,
                )
            )

        if is_ald_required(baseline):
            existing_ald = (
                session.execute(
                    select(ComplianceClock).where(
                        and_(
                            ComplianceClock.tenant_id == tenant_id,
                            ComplianceClock.circuit_id == circuit.circuit_id,
                            ComplianceClock.clock_type == "ALD_CALIBRATION",
                            ComplianceClock.status == "OPEN",
                        )
                    )
                )
                .scalars()
                .first()
            )
            if not existing_ald:
                opened_clocks.append(
                    _open_clock(
                        session,
                        tenant_id,
                        facility_id,
                        circuit.circuit_id,
                        event_id,
                        "ALD_CALIBRATION",
                        add_years_safe(service_date, 1),
                        base_url,
                    )
                )

    elif line.event_type == "INITIAL_VERIFICATION_TEST" and line.verification_test_passed:
        opened_clocks.append(
            _open_clock(
                session,
                tenant_id,
                facility_id,
                circuit.circuit_id,
                event_id,
                "FOLLOWUP_VERIFICATION_10D",
                service_date + timedelta(days=10),
                base_url,
            )
        )

    elif line.event_type == "FOLLOWUP_VERIFICATION_TEST" and line.verification_test_passed:
        open_clocks = (
            session.execute(
                select(ComplianceClock).where(
                    and_(
                        ComplianceClock.tenant_id == tenant_id,
                        ComplianceClock.circuit_id == circuit.circuit_id,
                        ComplianceClock.status == "OPEN",
                        ComplianceClock.clock_type.in_(
                            ["FOLLOWUP_VERIFICATION_10D", "REPAIR_14D", "REPAIR_30D", "REPAIR_120D"]
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        for clk in open_clocks:
            clk.status = "CLOSED"
            clk.closed_by_event_id = event_id
            clk.closed_at = utcnow()

    elif line.event_type == "ALD_CALIBRATION":
        open_ald = (
            session.execute(
                select(ComplianceClock).where(
                    and_(
                        ComplianceClock.tenant_id == tenant_id,
                        ComplianceClock.circuit_id == circuit.circuit_id,
                        ComplianceClock.status == "OPEN",
                        ComplianceClock.clock_type == "ALD_CALIBRATION",
                    )
                )
            )
            .scalars()
            .all()
        )
        for clk in open_ald:
            clk.status = "CLOSED"
            clk.closed_by_event_id = event_id
            clk.closed_at = utcnow()
        circuit.ald_status = "CALIBRATED"
        opened_clocks.append(
            _open_clock(
                session,
                tenant_id,
                facility_id,
                circuit.circuit_id,
                event_id,
                "ALD_CALIBRATION",
                add_years_safe(service_date, 1),
                base_url,
            )
        )

    elif line.event_type == "MOTHBALL_EVACUATION":
        circuit.mothballed_at = service_date
        open_repairs = (
            session.execute(
                select(ComplianceClock).where(
                    and_(
                        ComplianceClock.tenant_id == tenant_id,
                        ComplianceClock.circuit_id == circuit.circuit_id,
                        ComplianceClock.status == "OPEN",
                        ComplianceClock.clock_type.in_(["REPAIR_14D", "REPAIR_30D", "REPAIR_120D"]),
                    )
                )
            )
            .scalars()
            .all()
        )
        for clk in open_repairs:
            clk.status = "SUSPENDED_MOTHBALL"

    return {
        "event_id": event_id,
        "circuit_id": circuit.circuit_id,
        "status": "COMMITTED",
        "event_type": line.event_type,
        "calculation": calc_snapshot,
        "clocks_opened": opened_clocks,
    }


def process_extracted_invoice(
    session: Session,
    facility_id: str,
    invoice: ExtractedInvoiceEvent,
    r2_key: str,
    tenant_id: str = "default",
    has_prior_pre2026_records: bool = False,
    qbo_bill_id: Optional[str] = None,
    qbo_realm_id: Optional[str] = None,
    qbo_client: Optional[QBOClient] = None,
    base_url: str = BASE_PUBLIC_URL,
) -> dict[str, Any]:
    defects = validate_completeness(invoice.model_dump(mode="json"))
    if defects:
        hold_event_id = _new_id("evt")
        first_line = invoice.line_events[0] if invoice.line_events else None
        hold_row = EventLedger(
            event_id=hold_event_id,
            tenant_id=tenant_id,
            facility_id=facility_id,
            circuit_id=None,
            source_sha256=invoice.source_sha256,
            r2_key=r2_key,
            vendor_name=invoice.vendor_name,
            vendor_email=invoice.vendor_email,
            invoice_number=invoice.invoice_number,
            invoice_date=invoice.invoice_date,
            service_date=invoice.service_date,
            event_type=first_line.event_type if first_line else "REFRIGERANT_ADDITION",
            status="HOLD_COMPLIANCE",
            raw_unit_identifier=first_line.raw_unit_identifier if first_line else "UNKNOWN",
            refrigerant_ashrae_code=first_line.refrigerant_ashrae_code if first_line else None,
            lbs_added=first_line.lbs_added if first_line else None,
            technician_name=invoice.technician_name,
            epa_608_cert=invoice.epa_608_cert_number,
            defects_json=defects,
            calc_snapshot_json={"ap_gate": "HOLD_COMPLIANCE", "defects": defects},
        )
        session.add(hold_row)
        session.commit()

        bounce_email = send_email_via_resend(
            build_vendor_bounce_back_email(
                vendor_name=invoice.vendor_name,
                vendor_email=invoice.vendor_email,
                invoice_number=invoice.invoice_number,
                defects=defects,
                base_url=base_url,
            )
        )
        result: dict[str, Any] = {
            "status": "HOLD_COMPLIANCE",
            "tenant_id": tenant_id,
            "event_id": hold_event_id,
            "source_sha256": invoice.source_sha256,
            "extraction_tier": invoice.extraction_tier,
            "defects": defects,
            "bounce_back_email": bounce_email,
        }
        if qbo_bill_id:
            client = qbo_client or QBOClient.from_env()
            result["qbo_hold_action"] = client.hold_bill(
                bill_id=qbo_bill_id,
                invoice_number=invoice.invoice_number,
                defects=defects,
                realm_id=qbo_realm_id,
                session=session,
                tenant_id=tenant_id,
            )
        return result

    line_results: list[dict[str, Any]] = []
    overall_status = "COMMITTED"

    for line in invoice.line_events:
        circuit = resolve_circuit(
            session=session,
            tenant_id=tenant_id,
            facility_id=facility_id,
            raw_unit_identifier=line.raw_unit_identifier,
            serial_number=line.serial_number,
        )
        if circuit is None:
            overall_status = "NEEDS_BASELINE_CONFIRMATION"
            event_id = _new_id("evt")
            raw_token = _new_token()
            expires_at = utcnow() + timedelta(hours=DEFAULT_BASELINE_TOKEN_TTL_HOURS)
            pending_row = EventLedger(
                event_id=event_id,
                tenant_id=tenant_id,
                facility_id=facility_id,
                circuit_id=None,
                source_sha256=invoice.source_sha256,
                r2_key=r2_key,
                vendor_name=invoice.vendor_name,
                vendor_email=invoice.vendor_email,
                invoice_number=invoice.invoice_number,
                invoice_date=invoice.invoice_date,
                service_date=invoice.service_date,
                event_type=line.event_type,
                status="NEEDS_BASELINE_CONFIRMATION",
                raw_unit_identifier=line.raw_unit_identifier,
                refrigerant_ashrae_code=line.refrigerant_ashrae_code,
                lbs_added=line.lbs_added,
                lbs_recovered=line.lbs_recovered,
                lbs_purged_98pct=line.lbs_purged_destroyed_98pct,
                linked_seasonal_removal_id=line.linked_seasonal_removal_id,
                technician_name=invoice.technician_name,
                epa_608_cert=invoice.epa_608_cert_number,
                verification_method=line.verification_test_method,
                verification_passed=line.verification_test_passed,
                leak_location_notes=line.leak_location_notes,
                defects_json=[],
                calc_snapshot_json={
                    "reason": "Unrecognized unit identifier; baseline full charge confirmation required.",
                    "model_number": line.model_number,
                    "serial_number": line.serial_number,
                },
                baseline_token_hash=hash_token(raw_token),
                baseline_token_expires_at=expires_at,
            )
            session.add(pending_row)
            line_results.append(
                {
                    "event_id": event_id,
                    "status": "NEEDS_BASELINE_CONFIRMATION",
                    "raw_unit_identifier": line.raw_unit_identifier,
                    "baseline_token": raw_token,
                    "token_expires_at": expires_at.isoformat(),
                    "owner_magic_link": f"{base_url}/baseline/{raw_token}/confirm",
                }
            )
            continue

        line_results.append(
            _evaluate_and_commit_line(
                session=session,
                tenant_id=tenant_id,
                facility_id=facility_id,
                circuit=circuit,
                invoice=invoice,
                line=line,
                r2_key=r2_key,
                has_prior_pre2026_records=has_prior_pre2026_records,
                base_url=base_url,
            )
        )

    session.commit()
    return {
        "status": overall_status,
        "tenant_id": tenant_id,
        "facility_id": facility_id,
        "source_sha256": invoice.source_sha256,
        "r2_key": r2_key,
        "extraction_tier": invoice.extraction_tier,
        "results": line_results,
    }


def _get_clock_by_raw_token(session: Session, raw_token: str) -> ComplianceClock:
    token_digest = hash_token(raw_token)
    clock = (
        session.execute(
            select(ComplianceClock).where(ComplianceClock.completion_token_hash == token_digest)
        )
        .scalars()
        .first()
    )
    if not clock:
        raise LookupError("Invalid or unknown compliance clock token.")
    if clock.token_revoked_at is not None:
        raise TokenRevokedError("This compliance clock magic link has been revoked.")
    if clock.token_used_at is not None or clock.status == "CLOSED":
        raise TokenReplayError("This compliance clock magic link has already been used.")
    if is_token_expired(clock.token_expires_at):
        raise TokenExpiredError("This compliance clock magic link has expired.")
    return clock


def revoke_clock_token(session: Session, tenant_id: str, clock_id: str) -> dict[str, Any]:
    clock = (
        session.execute(
            select(ComplianceClock).where(
                and_(ComplianceClock.clock_id == clock_id, ComplianceClock.tenant_id == tenant_id)
            )
        )
        .scalars()
        .first()
    )
    if not clock:
        raise LookupError(f"Compliance clock '{clock_id}' not found for tenant '{tenant_id}'.")
    clock.token_revoked_at = utcnow()
    session.commit()
    return {"status": "REVOKED", "clock_id": clock.clock_id, "revoked_at": clock.token_revoked_at.isoformat()}


def rotate_clock_token(
    session: Session,
    tenant_id: str,
    clock_id: str,
    base_url: str = BASE_PUBLIC_URL,
    token_ttl_hours: int = DEFAULT_CLOCK_TOKEN_TTL_HOURS,
) -> dict[str, Any]:
    clock = (
        session.execute(
            select(ComplianceClock).where(
                and_(ComplianceClock.clock_id == clock_id, ComplianceClock.tenant_id == tenant_id)
            )
        )
        .scalars()
        .first()
    )
    if not clock:
        raise LookupError(f"Compliance clock '{clock_id}' not found for tenant '{tenant_id}'.")
    if clock.status == "CLOSED":
        raise TokenReplayError("Cannot rotate token for an already closed clock.")
    new_raw = _new_token()
    clock.completion_token_hash = hash_token(new_raw)
    clock.token_revoked_at = None
    clock.token_used_at = None
    clock.token_expires_at = utcnow() + timedelta(hours=token_ttl_hours)
    session.commit()
    return {
        "status": "ROTATED",
        "clock_id": clock.clock_id,
        "completion_token": new_raw,
        "token_expires_at": clock.token_expires_at.isoformat(),
        "magic_link": f"{base_url}/clocks/{new_raw}/complete",
    }


def complete_clock_by_token(
    session: Session,
    token: str,
    req: ClockCompletionRequest,
    vault: ImmutableVault,
    ticket_bytes: Optional[bytes] = None,
    ticket_filename: str = "zero_dollar_verification_ticket.pdf",
    base_url: str = BASE_PUBLIC_URL,
) -> dict[str, Any]:
    """Close an open compliance clock atomically via single-use magic link (race-safe under concurrency)."""
    clock = _get_clock_by_raw_token(session, token)
    now = utcnow()

    # Atomic conditional UPDATE prevents concurrent race conditions (strictly 1 winner, all others 409)
    claim_stmt = (
        update(ComplianceClock)
        .where(
            and_(
                ComplianceClock.clock_id == clock.clock_id,
                ComplianceClock.completion_token_hash == hash_token(token),
                ComplianceClock.token_expires_at > now,
                ComplianceClock.token_used_at.is_(None),
                ComplianceClock.token_revoked_at.is_(None),
            )
        )
        .values(token_used_at=now).execution_options(synchronize_session="fetch")
    )
    claim_res = session.execute(claim_stmt)
    if claim_res.rowcount != 1:
        session.rollback()
        raise TokenReplayError("This compliance clock magic link has already been consumed concurrently.")

    circuit = session.get(Circuit, clock.circuit_id)
    assert circuit is not None

    raw_bytes = ticket_bytes or (
        f"ZERO-DOLLAR CLOSURE TICKET\nClock: {clock.clock_id}\nType: {clock.clock_type}\n"
        f"Date: {req.service_date.isoformat()}\nTech: {req.technician_name} ({req.epa_608_cert_number})\n"
        f"Method: {req.verification_test_method}\nPassed: {req.verification_test_passed}\n"
    ).encode("utf-8")

    sha, r2_key = vault.archive(
        raw_bytes,
        clock.facility_id,
        ticket_filename,
        retention_years=5,
        tenant_id=clock.tenant_id,
    )

    clock_to_event_type = {
        "REPAIR_14D": "INITIAL_VERIFICATION_TEST",
        "REPAIR_30D": "INITIAL_VERIFICATION_TEST",
        "REPAIR_120D": "INITIAL_VERIFICATION_TEST",
        "FOLLOWUP_VERIFICATION_10D": "FOLLOWUP_VERIFICATION_TEST",
        "QUARTERLY_INSPECTION": "PERIODIC_LEAK_INSPECTION",
        "ANNUAL_INSPECTION": "PERIODIC_LEAK_INSPECTION",
        "ALD_CALIBRATION": "ALD_CALIBRATION",
    }
    event_type = clock_to_event_type.get(clock.clock_type, "PERIODIC_LEAK_INSPECTION")

    if event_type in ("INITIAL_VERIFICATION_TEST", "FOLLOWUP_VERIFICATION_TEST"):
        if not req.verification_test_method or req.verification_test_passed is None:
            session.rollback()
            raise ValueError(
                "Verification test closure requires both verification_test_method and verification_test_passed."
            )

    event_id = _new_id("evt")
    closure_event = EventLedger(
        event_id=event_id,
        tenant_id=clock.tenant_id,
        facility_id=clock.facility_id,
        circuit_id=clock.circuit_id,
        source_sha256=sha,
        r2_key=r2_key,
        vendor_name="Magic-Link Field Closure",
        invoice_number=f"ZERO-DOLLAR-{clock.clock_id}",
        invoice_date=req.service_date,
        service_date=req.service_date,
        event_type=event_type,
        status="COMMITTED",
        raw_unit_identifier=circuit.unit_identifier,
        refrigerant_ashrae_code=circuit.refrigerant,
        lbs_added=0.0,
        technician_name=req.technician_name,
        epa_608_cert=req.epa_608_cert_number,
        verification_method=req.verification_test_method,
        verification_passed=req.verification_test_passed,
        leak_location_notes=req.leak_location_notes or req.notes,
        defects_json=[],
        calc_snapshot_json={"closed_clock_id": clock.clock_id, "clock_type": clock.clock_type},
    )
    session.add(closure_event)
    session.flush()

    opened_followup: list[dict[str, Any]] = []
    if event_type in ("INITIAL_VERIFICATION_TEST", "FOLLOWUP_VERIFICATION_TEST") and not req.verification_test_passed:
        clock_status = "OPEN"
    else:
        clock.status = "CLOSED"
        clock.closed_by_event_id = event_id
        clock.closed_at = now
        clock_status = "CLOSED"

        if event_type == "INITIAL_VERIFICATION_TEST" and req.verification_test_passed:
            opened_followup.append(
                _open_clock(
                    session,
                    clock.tenant_id,
                    clock.facility_id,
                    clock.circuit_id,
                    event_id,
                    "FOLLOWUP_VERIFICATION_10D",
                    req.service_date + timedelta(days=10),
                    base_url,
                )
            )
        elif event_type == "ALD_CALIBRATION":
            circuit.ald_status = "CALIBRATED"
            opened_followup.append(
                _open_clock(
                    session,
                    clock.tenant_id,
                    clock.facility_id,
                    clock.circuit_id,
                    event_id,
                    "ALD_CALIBRATION",
                    add_years_safe(req.service_date, 1),
                    base_url,
                )
            )

    session.commit()
    return {
        "status": clock_status,
        "clock_id": clock.clock_id,
        "closed_by_event_id": event_id,
        "event_type": event_type,
        "source_sha256": sha,
        "followup_clocks_opened": opened_followup,
    }


def _get_pending_event_by_baseline_token(session: Session, raw_token: str) -> EventLedger:
    digest = hash_token(raw_token)
    pending = (
        session.execute(select(EventLedger).where(EventLedger.baseline_token_hash == digest))
        .scalars()
        .first()
    )
    if not pending:
        raise LookupError("Invalid or unknown baseline confirmation token.")
    if pending.baseline_token_revoked_at is not None:
        raise TokenRevokedError("This baseline confirmation magic link has been revoked.")
    if pending.baseline_token_used_at is not None or pending.status == "SUPERSEDED_BY_BASELINE":
        raise TokenReplayError("This baseline confirmation magic link has already been used.")
    if is_token_expired(pending.baseline_token_expires_at):
        raise TokenExpiredError("This baseline confirmation magic link has expired.")
    return pending


def confirm_baseline_by_token(
    session: Session,
    token: str,
    req: BaselineConfirmationRequest,
    base_url: str = BASE_PUBLIC_URL,
) -> dict[str, Any]:
    pending = _get_pending_event_by_baseline_token(session, token)
    now = utcnow()
    claim_res = session.execute(
        update(EventLedger)
        .where(
            and_(
                EventLedger.event_id == pending.event_id,
                EventLedger.baseline_token_hash == hash_token(token),
                EventLedger.baseline_token_expires_at > now,
                EventLedger.baseline_token_used_at.is_(None),
                EventLedger.baseline_token_revoked_at.is_(None),
            )
        )
        .values(baseline_token_used_at=now).execution_options(synchronize_session="fetch")
    )
    if claim_res.rowcount != 1:
        session.rollback()
        raise TokenReplayError("This baseline confirmation magic link has already been consumed concurrently.")

    ref_info = lookup_refrigerant(req.refrigerant)
    circuit_id = req.circuit_id or _new_id("ckt")
    baseline_dc = CircuitBaseline(
        circuit_id=circuit_id,
        state_code=req.state_code.upper(),
        category=req.category,
        full_charge_lbs=req.full_charge_lbs,
        gwp_100=ref_info["gwp_100"],
        gwp_20=ref_info["gwp_20"],
        is_regulated_hfc=ref_info["is_regulated_hfc"],
        method=req.method_locked,
        needs_ipr_shutdown=req.needs_ipr_shutdown,
        is_ods_only=ref_info["is_ods_only"],
        install_date=req.install_date,
    )

    circuit = Circuit(
        circuit_id=circuit_id,
        tenant_id=pending.tenant_id,
        facility_id=pending.facility_id,
        state_code=req.state_code.upper(),
        unit_identifier=req.unit_identifier,
        model_number=(pending.calc_snapshot_json or {}).get("model_number"),
        serial_number=(pending.calc_snapshot_json or {}).get("serial_number"),
        category=req.category,
        full_charge_lbs=req.full_charge_lbs,
        full_charge_method=req.full_charge_method,
        full_charge_revisions_json=[
            {
                "date": date.today().isoformat(),
                "full_charge_lbs": req.full_charge_lbs,
                "method": req.full_charge_method,
                "source": "OWNER_MAGIC_LINK",
            }
        ],
        refrigerant=ref_info["ashrae_code"],
        gwp_100=ref_info["gwp_100"],
        gwp_20=ref_info["gwp_20"],
        is_regulated_hfc=ref_info["is_regulated_hfc"],
        is_ods_only=ref_info["is_ods_only"],
        install_date=req.install_date,
        method_locked=req.method_locked,
        needs_ipr_shutdown=req.needs_ipr_shutdown,
        ald_status="REQUIRED" if is_ald_required(baseline_dc) else "NOT_REQUIRED",
    )
    session.add(circuit)
    session.flush()

    invoice = ExtractedInvoiceEvent(
        source_sha256=pending.source_sha256,
        vendor_name=pending.vendor_name,
        vendor_email=pending.vendor_email,
        invoice_number=pending.invoice_number,
        invoice_date=pending.invoice_date,
        service_date=pending.service_date,
        technician_name=pending.technician_name,
        epa_608_cert_number=pending.epa_608_cert,
        is_lump_sum_refrigerant_suspected=False,
        extraction_confidence=1.0,
        extraction_tier="FAST_PATH",
        line_events=[
            ExtractedLineEvent(
                event_type=pending.event_type,  # type: ignore[arg-type]
                raw_unit_identifier=pending.raw_unit_identifier,
                refrigerant_ashrae_code=pending.refrigerant_ashrae_code or ref_info["ashrae_code"],
                lbs_added=pending.lbs_added,
                lbs_recovered=pending.lbs_recovered,
                lbs_purged_destroyed_98pct=pending.lbs_purged_98pct,
                linked_seasonal_removal_id=pending.linked_seasonal_removal_id,
                verification_test_method=pending.verification_method,
                verification_test_passed=pending.verification_passed,
                leak_location_notes=pending.leak_location_notes,
            )
        ],
    )
    pending.status = "SUPERSEDED_BY_BASELINE"
    pending.circuit_id = circuit.circuit_id
    eval_res = _evaluate_and_commit_line(
        session=session,
        tenant_id=pending.tenant_id,
        facility_id=pending.facility_id,
        circuit=circuit,
        invoice=invoice,
        line=invoice.line_events[0],
        r2_key=pending.r2_key,
        base_url=base_url,
    )
    session.commit()
    return {
        "status": "CONFIRMED_AND_COMMITTED",
        "circuit_id": circuit.circuit_id,
        "event_result": eval_res,
    }


def ingest_inbound_email(
    session: Session,
    payload: dict[str, Any],
    extractor: TieredVLMExtractor,
    tenant_id: str,
    facility_id_override: Optional[str] = None,
    base_url: str = BASE_PUBLIC_URL,
) -> dict[str, Any]:
    parsed = parse_inbound_email_webhook(payload)
    target_facility = facility_id_override or parsed.facility_id

    if not is_hvac_document(parsed.subject, parsed.sender_email, parsed.text_body):
        return {
            "status": "IGNORED_NON_HVAC",
            "provider": parsed.provider,
            "tenant_id": tenant_id,
            "facility_id": target_facility,
            "subject": parsed.subject,
        }

    if not parsed.attachments:
        return {
            "status": "IGNORED_NO_ATTACHMENTS",
            "provider": parsed.provider,
            "tenant_id": tenant_id,
            "facility_id": target_facility,
        }

    outcomes: list[dict[str, Any]] = []
    for att in parsed.attachments:
        invoice, r2_key = extractor.extract_document(
            content=att.content,
            filename=att.filename,
            facility_id=target_facility,
            mime_type=att.content_type,
            tenant_id=tenant_id,
        )
        if not invoice.vendor_email:
            invoice.vendor_email = parsed.sender_email
        outcomes.append(
            process_extracted_invoice(
                session=session,
                facility_id=target_facility,
                invoice=invoice,
                r2_key=r2_key,
                tenant_id=tenant_id,
                base_url=base_url,
            )
        )

    return {
        "provider": parsed.provider,
        "tenant_id": tenant_id,
        "facility_id": target_facility,
        "processed_count": len(outcomes),
        "outcomes": outcomes,
    }
