"""Authentication, tenant isolation, server-side webhook binding, rate limiting, and cryptographic signature verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import Header, HTTPException, Request
from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from cfr84_gate.models import TenantWebhookBinding

STATUTORY_VALIDATION_NOTICE = (
    "INDEPENDENT VALIDATION NOTICE: Calculations implement 40 CFR Part 84 Subpart C "
    "(including 89 FR 82724 transition rules), CA CARB RMP (17 CCR § 95380), NY DEC Part 494, "
    "and WA WAC 173-443 as of December 2026. Outputs are deterministic compliance aids and do not "
    "constitute legal advice; facility owners should have independent environmental/legal counsel "
    "verify filings prior to submission to EPA CDX/HAWK or state RMP portals."
)


class TokenExpiredError(Exception):
    """Raised when a magic-link token has passed its expiration timestamp."""


class TokenRevokedError(Exception):
    """Raised when a magic-link token has been explicitly revoked."""


class TokenReplayError(Exception):
    """Raised when a single-use magic-link token is replayed after consumption."""


def hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a raw magic-link token (raw tokens are never persisted)."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def is_token_expired(expires_at: Optional[datetime], now: Optional[datetime] = None) -> bool:
    if expires_at is None:
        return False
    current = now or datetime.now(timezone.utc)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return current >= expires_at


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    role: str = "admin"
    allowed_facilities: Optional[frozenset[str]] = None

    def assert_facility_access(self, facility_id: str) -> None:
        if self.allowed_facilities is not None and facility_id not in self.allowed_facilities:
            raise HTTPException(
                status_code=403,
                detail=f"Tenant '{self.tenant_id}' is not authorized to access facility '{facility_id}'.",
            )


class APIKeyRegistry:
    """In-memory API key -> TenantContext registry loaded from CFR84_API_KEYS_JSON or explicit config."""

    def __init__(
        self,
        keys: Optional[dict[str, dict[str, Any]]] = None,
        allow_insecure_dev: Optional[bool] = None,
    ) -> None:
        if keys is not None:
            raw_keys = keys
        else:
            env_json = os.getenv("CFR84_API_KEYS_JSON", "").strip()
            raw_keys = json.loads(env_json) if env_json else {}

        self._keys: dict[str, TenantContext] = {}
        for api_key, meta in raw_keys.items():
            facilities = meta.get("facilities")
            self._keys[api_key] = TenantContext(
                tenant_id=str(meta["tenant_id"]),
                role=str(meta.get("role", "admin")),
                allowed_facilities=frozenset(facilities) if facilities is not None else None,
            )

        if allow_insecure_dev is not None:
            self.allow_insecure_dev = allow_insecure_dev
        else:
            self.allow_insecure_dev = (
                os.getenv("CFR84_ALLOW_INSECURE_DEV", "false").strip().lower() in ("1", "true", "yes")
            )

    def authenticate(self, raw_key: Optional[str]) -> TenantContext:
        if not raw_key:
            if self.allow_insecure_dev and not self._keys:
                return TenantContext(tenant_id="default", role="dev")
            raise HTTPException(status_code=401, detail="Missing API key (provide X-API-Key or Bearer token).")

        matched: Optional[TenantContext] = None
        for configured_key, ctx in self._keys.items():
            if hmac.compare_digest(raw_key, configured_key):
                matched = ctx

        if matched is None:
            raise HTTPException(status_code=401, detail="Invalid API key.")
        return matched


def extract_bearer_or_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> Optional[str]:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


# --- Trusted Server-Side Webhook-to-Tenant Resolution ---


def resolve_trusted_webhook_binding(
    session: Session,
    provider: str,
    external_key: str,
) -> TenantWebhookBinding:
    """Resolve tenant_id & facility_id strictly from server-side DB bindings (never caller-supplied headers)."""
    normalized = external_key.strip().lower() if provider == "INBOUND_EMAIL" else external_key.strip()
    binding = (
        session.execute(
            select(TenantWebhookBinding).where(
                and_(
                    TenantWebhookBinding.provider == provider,
                    TenantWebhookBinding.external_key == normalized,
                    TenantWebhookBinding.active.is_(True),
                )
            )
        )
        .scalars()
        .first()
    )
    if not binding:
        raise HTTPException(
            status_code=403,
            detail=f"Unregistered webhook source ({provider}: {normalized!r}). Register a server-side binding first.",
        )
    return binding


# --- Sliding-Window Public Endpoint Rate Limiter ---


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter for public endpoints."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str, now: Optional[float] = None) -> tuple[bool, int]:
        ts = now if now is not None else time.monotonic()
        cutoff = ts - self.window_seconds
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (ts - q[0])))
                return False, retry_after
            q.append(ts)
            return True, 0


# --- Cryptographic Webhook Signature Verifiers ---


def compute_qbo_signature(raw_body: bytes, verifier_token: str) -> str:
    digest = hmac.new(verifier_token.encode("utf-8"), raw_body, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_qbo_signature(
    raw_body: bytes,
    intuit_signature: Optional[str],
    verifier_token: str,
) -> bool:
    if not intuit_signature or not verifier_token:
        return False
    expected = compute_qbo_signature(raw_body, verifier_token)
    return hmac.compare_digest(intuit_signature.strip(), expected)


def compute_svix_signature(
    raw_body: bytes,
    svix_id: str,
    svix_timestamp: str,
    secret: str,
) -> str:
    secret_key = secret[6:] if secret.startswith("whsec_") else secret
    try:
        key_bytes = base64.b64decode(secret_key)
    except Exception:
        key_bytes = secret_key.encode("utf-8")
    signed_content = f"{svix_id}.{svix_timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(key_bytes, signed_content, hashlib.sha256).digest()
    return "v1," + base64.b64encode(digest).decode("ascii")


def verify_resend_svix_signature(
    raw_body: bytes,
    svix_id: Optional[str],
    svix_timestamp: Optional[str],
    svix_signature: Optional[str],
    secret: str,
    tolerance_seconds: int = 300,
    now_ts: Optional[int] = None,
) -> bool:
    if not (svix_id and svix_timestamp and svix_signature and secret):
        return False
    try:
        ts_int = int(svix_timestamp)
    except ValueError:
        return False
    current = now_ts if now_ts is not None else int(time.time())
    if abs(current - ts_int) > tolerance_seconds:
        return False

    expected = compute_svix_signature(raw_body, svix_id, svix_timestamp, secret)
    for candidate in svix_signature.split(" "):
        if hmac.compare_digest(candidate.strip(), expected):
            return True
    return False


def compute_stripe_signature(raw_body: bytes, timestamp: str, webhook_secret: str) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    sig_hex = hmac.new(webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig_hex}"


def verify_stripe_signature(
    raw_body: bytes,
    stripe_signature: Optional[str],
    webhook_secret: str,
    tolerance_seconds: int = 300,
    now_ts: Optional[int] = None,
) -> bool:
    if not stripe_signature or not webhook_secret:
        return False
    parts: dict[str, list[str]] = {}
    for item in stripe_signature.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts.setdefault(k, []).append(v)
    timestamps = parts.get("t")
    v1_sigs = parts.get("v1")
    if not timestamps or not v1_sigs:
        return False
    try:
        ts_int = int(timestamps[0])
    except ValueError:
        return False
    current = now_ts if now_ts is not None else int(time.time())
    if abs(current - ts_int) > tolerance_seconds:
        return False
    signed_payload = f"{timestamps[0]}.".encode("utf-8") + raw_body
    expected_hex = hmac.new(webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(sig, expected_hex) for sig in v1_sigs)


def verify_shared_webhook_secret(provided: Optional[str], expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.strip(), expected.strip())


def verify_inbound_email_webhook_request(
    request: Request,
    raw_body: bytes,
    webhook_secrets: dict[str, str],
    require_signatures: bool = True,
) -> str:
    postmark_secret = webhook_secrets.get("postmark", "")
    resend_secret = webhook_secrets.get("resend", "")
    ses_secret = webhook_secrets.get("ses", "")

    has_any_secret = bool(postmark_secret or resend_secret or ses_secret)
    if not has_any_secret and not require_signatures:
        return "UNVERIFIED_DEV"

    svix_sig = request.headers.get("svix-signature")
    if svix_sig and resend_secret:
        ok = verify_resend_svix_signature(
            raw_body=raw_body,
            svix_id=request.headers.get("svix-id"),
            svix_timestamp=request.headers.get("svix-timestamp"),
            svix_signature=svix_sig,
            secret=resend_secret,
        )
        if ok:
            return "RESEND"
        raise HTTPException(status_code=401, detail="Invalid Resend/Svix webhook signature.")

    pm_header = request.headers.get("x-postmark-webhook-secret")
    if pm_header and postmark_secret:
        if verify_shared_webhook_secret(pm_header, postmark_secret):
            return "POSTMARK"
        raise HTTPException(status_code=401, detail="Invalid Postmark webhook secret.")

    ses_header = request.headers.get("x-ses-webhook-secret")
    if ses_header and ses_secret:
        if verify_shared_webhook_secret(ses_header, ses_secret):
            return "SES"
        raise HTTPException(status_code=401, detail="Invalid SES webhook secret.")

    if require_signatures or has_any_secret:
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid webhook signature header (svix-signature, x-postmark-webhook-secret, or x-ses-webhook-secret).",
        )
    return "UNVERIFIED_DEV"
