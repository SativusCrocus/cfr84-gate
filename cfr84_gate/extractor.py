"""Tiered Vision-Language PDF extractor with SHA-256 immutable Cloudflare R2 (SigV4) archival & live retention verification.

Pipeline:
  1. Compute SHA-256 before any AI parsing & write immutably to Cloudflare R2 (via S3 SigV4 HTTP PUT
     with Object Lock retention headers) or local disk vault fallback.
  2. Live R2 retention verification (`HEAD` with SigV4) checking SHA-256 metadata, Object Lock mode,
     and `x-amz-object-lock-retain-until-date` >= required statutory retention window.
  3. Lightweight HVAC/R pre-filter to ignore non-HVAC AP bills (utilities, janitorial, etc.).
  4. Fast-path JSON ingestion OR Tier 1 Gemini 2.5 Flash -> automatic Tier 2 Claude Sonnet 4.6 escalation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote, urlparse

import httpx

from cfr84_gate.schemas import ExtractedInvoiceEvent

HVAC_KEYWORDS = (
    "refrigerant",
    "hvac",
    "r-404a",
    "r-448a",
    "r-449a",
    "r-410a",
    "r-134a",
    "r-454b",
    "r-32",
    "r-22",
    "r-507a",
    "r-407a",
    "compressor",
    "evaporator",
    "condenser",
    "chiller",
    "walk-in",
    "cooler",
    "freezer",
    "rack",
    "rtu",
    "vrf",
    "leak",
    "epa 608",
    "ald",
    "recharge",
)

EXTRACTION_SYSTEM_PROMPT = """You are a 40 CFR Part 84 Subpart C HVAC/R invoice extractor.
Return ONLY valid JSON matching the ExtractedInvoiceEvent schema.
Rules:
1. Never invent pounds added, ASHRAE refrigerant codes, service_date, or EPA 608 cert numbers.
2. Set is_lump_sum_refrigerant_suspected=true if refrigerant is bundled into a flat-rate charge
   (e.g., "Leak repair & recharge — $1,450") without itemized exact lbs and refrigerant type.
3. Distinguish service_date (date technician performed work) from invoice_date (billing date).
4. Set extraction_confidence between 0.0 and 1.0 reflecting OCR clarity and field certainty."""


def compute_sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def is_hvac_document(subject: str = "", vendor_name: str = "", text_preview: str = "") -> bool:
    haystack = f"{subject} {vendor_name} {text_preview}".lower()
    return any(kw in haystack for kw in HVAC_KEYWORDS)


def has_line_item_math_mismatch(event: ExtractedInvoiceEvent) -> bool:
    for line in event.line_events:
        if (
            line.lbs_added is not None
            and line.unit_price_usd is not None
            and line.line_total_usd is not None
        ):
            expected = round(line.lbs_added * line.unit_price_usd, 2)
            if abs(expected - line.line_total_usd) > 0.05:
                return True
    return False


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_s3_v4_headers(
    method: str,
    url: str,
    access_key: str,
    secret_key: str,
    payload_sha256: str,
    extra_headers: Optional[dict[str, str]] = None,
    region: str = "auto",
    now_utc: Optional[datetime] = None,
) -> dict[str, str]:
    """Generate AWS Signature Version 4 headers for Cloudflare R2 (zero boto3 dependency)."""
    dt = now_utc or datetime.now(timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    parsed = urlparse(url)
    host = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")
    canonical_querystring = parsed.query

    headers_lower: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_sha256,
        "x-amz-date": amz_date,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            headers_lower[k.lower()] = v.strip()

    sorted_keys = sorted(headers_lower.keys())
    canonical_headers = "".join(f"{k}:{headers_lower[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join(
        [method.upper(), canonical_uri, canonical_querystring, canonical_headers, signed_headers, payload_sha256]
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    out_headers = dict(extra_headers or {})
    out_headers["x-amz-date"] = amz_date
    out_headers["x-amz-content-sha256"] = payload_sha256
    out_headers["Authorization"] = authorization
    return out_headers


@dataclass
class ImmutableVault:
    """SHA-256 content-addressed immutable archive with live Cloudflare R2 SigV4 upload & retention verification."""

    vault_dir: Path
    r2_bucket: Optional[str] = None
    r2_endpoint_url: Optional[str] = None
    r2_access_key_id: Optional[str] = None
    r2_secret_access_key: Optional[str] = None
    r2_object_lock_mode: Optional[str] = None
    http_client: Optional[httpx.Client] = None

    @property
    def r2_enabled(self) -> bool:
        return bool(
            self.r2_endpoint_url
            and self.r2_bucket
            and self.r2_access_key_id
            and self.r2_secret_access_key
        )

    @classmethod
    def from_env(
        cls,
        vault_dir: Optional[str | Path] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> "ImmutableVault":
        base = Path(vault_dir or os.getenv("CFR84_VAULT_DIR", "./vault"))
        base.mkdir(parents=True, exist_ok=True)
        return cls(
            vault_dir=base,
            r2_bucket=os.getenv("R2_BUCKET_NAME"),
            r2_endpoint_url=os.getenv("R2_ENDPOINT_URL"),
            r2_access_key_id=os.getenv("R2_ACCESS_KEY_ID"),
            r2_secret_access_key=os.getenv("R2_SECRET_ACCESS_KEY"),
            r2_object_lock_mode=os.getenv("R2_OBJECT_LOCK_MODE"),
            http_client=http_client,
        )

    def _object_url(self, r2_key: str) -> str:
        assert self.r2_endpoint_url and self.r2_bucket
        return f"{self.r2_endpoint_url.rstrip('/')}/{self.r2_bucket}/{r2_key.lstrip('/')}"

    def _upload_to_r2(self, content: bytes, sha: str, r2_key: str, retention_years: int) -> None:
        assert self.r2_access_key_id and self.r2_secret_access_key
        url = self._object_url(r2_key)
        extra_headers: dict[str, str] = {
            "content-type": "application/octet-stream",
            "x-amz-meta-sha256": sha,
            "x-amz-meta-retention-years": str(retention_years),
        }
        if self.r2_object_lock_mode:
            retain_until = (datetime.now(timezone.utc) + timedelta(days=365 * retention_years)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            extra_headers["x-amz-object-lock-mode"] = self.r2_object_lock_mode.upper()
            extra_headers["x-amz-object-lock-retain-until-date"] = retain_until

        headers = sign_s3_v4_headers(
            method="PUT",
            url=url,
            access_key=self.r2_access_key_id,
            secret_key=self.r2_secret_access_key,
            payload_sha256=sha,
            extra_headers=extra_headers,
        )
        client = self.http_client or httpx.Client(timeout=20.0)
        close_after = self.http_client is None
        try:
            resp = client.put(url, content=content, headers=headers)
            resp.raise_for_status()
        finally:
            if close_after:
                client.close()

    def _download_from_r2(self, r2_key: str) -> Optional[bytes]:
        assert self.r2_access_key_id and self.r2_secret_access_key
        url = self._object_url(r2_key)
        empty_sha = compute_sha256(b"")
        headers = sign_s3_v4_headers(
            method="GET",
            url=url,
            access_key=self.r2_access_key_id,
            secret_key=self.r2_secret_access_key,
            payload_sha256=empty_sha,
        )
        client = self.http_client or httpx.Client(timeout=20.0)
        close_after = self.http_client is None
        try:
            resp = client.get(url, headers=headers)
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            return resp.content
        finally:
            if close_after:
                client.close()

    def verify_retention(
        self,
        r2_key: str,
        expected_sha256: str,
        min_retention_years: int = 3,
    ) -> dict[str, Any]:
        """Live Cloudflare R2 HEAD verification of SHA-256 digest, Object Lock mode, and retain-until date."""
        if any(part in ("", ".", "..") or "\\" in part for part in r2_key.split("/")):
            raise ValueError("Invalid archive key.")
        if not self.r2_enabled:
            target = (self.vault_dir / r2_key).resolve()
            if not target.is_relative_to(self.vault_dir.resolve()):
                raise ValueError("Invalid archive path.")
            if not target.exists():
                return {"verified": False, "backend": "local_vault", "r2_key": r2_key, "reason": "OBJECT_MISSING"}
            actual_sha = compute_sha256(target.read_bytes())
            return {
                "verified": False,
                "backend": "local_vault",
                "r2_key": r2_key,
                "sha256_match": actual_sha == expected_sha256,
                "object_lock_enforced": False,
                "reason": "LOCAL_VAULT_NO_WORM_LOCK" if actual_sha == expected_sha256 else "SHA256_MISMATCH",
            }

        assert self.r2_access_key_id and self.r2_secret_access_key
        url = self._object_url(r2_key)
        headers = sign_s3_v4_headers(
            method="HEAD",
            url=url,
            access_key=self.r2_access_key_id,
            secret_key=self.r2_secret_access_key,
            payload_sha256=compute_sha256(b""),
        )
        client = self.http_client or httpx.Client(timeout=20.0)
        close_after = self.http_client is None
        try:
            resp = client.head(url, headers=headers)
            if resp.status_code == 404:
                return {"verified": False, "backend": "cloudflare_r2", "r2_key": r2_key, "reason": "OBJECT_MISSING"}
            resp.raise_for_status()

            meta_sha = resp.headers.get("x-amz-meta-sha256", "")
            lock_mode = resp.headers.get("x-amz-object-lock-mode", "").upper()
            retain_until_str = resp.headers.get("x-amz-object-lock-retain-until-date", "")

            sha_match = meta_sha == expected_sha256
            lock_mode_ok = lock_mode in ("COMPLIANCE", "GOVERNANCE")
            retain_ok = False
            if retain_until_str:
                retain_dt = datetime.fromisoformat(retain_until_str.replace("Z", "+00:00"))
                min_target = datetime.now(timezone.utc) + timedelta(days=365 * min_retention_years - 2)
                retain_ok = retain_dt >= min_target

            verified = sha_match and lock_mode_ok and retain_ok
            return {
                "verified": verified,
                "backend": "cloudflare_r2",
                "r2_key": r2_key,
                "sha256_match": sha_match,
                "object_lock_mode": lock_mode or None,
                "retain_until": retain_until_str or None,
                "min_retention_years": min_retention_years,
                "object_lock_enforced": lock_mode_ok and retain_ok,
            }
        finally:
            if close_after:
                client.close()

    def archive(
        self,
        content: bytes,
        facility_id: str,
        filename: str,
        retention_years: int = 5,
        tenant_id: str = "default",
    ) -> tuple[str, str]:
        """Hash content with SHA-256 and store immutably in R2 (if configured) or local vault."""
        for component in (tenant_id, facility_id):
            if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", component):
                raise ValueError("Invalid archive tenant or facility identifier.")
        sha = compute_sha256(content)
        ext = Path(filename).suffix.lower() or ".pdf"
        if not re.fullmatch(r"\.[a-z0-9]{1,12}", ext):
            ext = ".bin"
        r2_key = f"{tenant_id}/{facility_id}/{retention_years}yr/{sha}{ext}"

        if self.r2_enabled:
            self._upload_to_r2(content=content, sha=sha, r2_key=r2_key, retention_years=retention_years)
        else:
            target = (self.vault_dir / r2_key).resolve()
            if not target.is_relative_to(self.vault_dir.resolve()):
                raise ValueError("Invalid archive path.")
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                target.write_bytes(content)

        return sha, r2_key

    def read_bytes(self, r2_key: str) -> Optional[bytes]:
        parts = r2_key.split("/")
        if any(part in ("", ".", "..") or "\\" in part for part in parts):
            raise ValueError("Invalid archive key.")
        if self.r2_enabled:
            return self._download_from_r2(r2_key)
        target = (self.vault_dir / r2_key).resolve()
        if not target.is_relative_to(self.vault_dir.resolve()):
            raise ValueError("Invalid archive path.")
        if target.exists():
            return target.read_bytes()
        return None


TierCaller = Callable[[bytes, str, str], dict[str, Any]]


class TieredVLMExtractor:
    """Tier 1 Gemini 2.5 Flash -> automatic Tier 2 Claude Sonnet 4.6 escalation extractor."""

    CONFIDENCE_THRESHOLD = 0.92

    def __init__(
        self,
        vault: Optional[ImmutableVault] = None,
        tier1_caller: Optional[TierCaller] = None,
        tier2_caller: Optional[TierCaller] = None,
    ) -> None:
        self.vault = vault or ImmutableVault.from_env()
        self._tier1_caller = tier1_caller or self._call_gemini_2_5_flash
        self._tier2_caller = tier2_caller or self._call_claude_sonnet_4_6

    def extract_document(
        self,
        content: bytes,
        filename: str,
        facility_id: str,
        mime_type: str = "application/pdf",
        retention_years: int = 5,
        tenant_id: str = "default",
    ) -> tuple[ExtractedInvoiceEvent, str]:
        sha, r2_key = self.vault.archive(
            content=content,
            facility_id=facility_id,
            filename=filename,
            retention_years=retention_years,
            tenant_id=tenant_id,
        )

        if mime_type == "application/json" or filename.lower().endswith(".json"):
            raw = json.loads(content.decode("utf-8"))
            raw["source_sha256"] = sha
            raw.setdefault("extraction_tier", "FAST_PATH")
            return ExtractedInvoiceEvent.model_validate(raw), r2_key

        t1_raw = self._tier1_caller(content, mime_type, sha)
        t1_raw["source_sha256"] = sha
        t1_raw["extraction_tier"] = "TIER1_GEMINI_2_5_FLASH"
        t1_event = ExtractedInvoiceEvent.model_validate(t1_raw)

        needs_escalation = (
            t1_event.extraction_confidence < self.CONFIDENCE_THRESHOLD
            or t1_event.is_lump_sum_refrigerant_suspected
            or has_line_item_math_mismatch(t1_event)
        )
        if not needs_escalation:
            return t1_event, r2_key

        t2_raw = self._tier2_caller(content, mime_type, sha)
        t2_raw["source_sha256"] = sha
        t2_raw["extraction_tier"] = "TIER2_CLAUDE_SONNET_4_6"
        t2_event = ExtractedInvoiceEvent.model_validate(t2_raw)
        return t2_event, r2_key

    @staticmethod
    def _call_gemini_2_5_flash(content: bytes, mime_type: str, source_sha256: str) -> dict[str, Any]:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError(
                "GEMINI_API_KEY is required for live Tier 1 PDF extraction (or pass JSON fixture / mock caller)."
            )
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=[
                types.Part.from_bytes(data=content, mime_type=mime_type),
                f"{EXTRACTION_SYSTEM_PROMPT}\nUse source_sha256={source_sha256}.",
            ],
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=ExtractedInvoiceEvent,
                temperature=0.0,
            ),
        )
        return json.loads(response.text)

    @staticmethod
    def _call_claude_sonnet_4_6(content: bytes, mime_type: str, source_sha256: str) -> dict[str, Any]:
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError(
                "ANTHROPIC_API_KEY is required for live Tier 2 PDF escalation (or pass mock caller)."
            )
        import anthropic

        client = anthropic.Anthropic(api_key=api_key)
        encoded = base64.standard_b64encode(content).decode("ascii")
        media_block: dict[str, Any]
        if mime_type == "application/pdf":
            media_block = {
                "type": "document",
                "source": {
                    "type": "base64",
                    "media_type": "application/pdf",
                    "data": encoded,
                },
            }
        else:
            media_block = {
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": mime_type,
                    "data": encoded,
                },
            }

        message = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=2048,
            temperature=0.0,
            system=EXTRACTION_SYSTEM_PROMPT,
            messages=[
                {
                    "role": "user",
                    "content": [
                        media_block,
                        {
                            "type": "text",
                            "text": (
                                f"Extract the HVAC/R service invoice into strict JSON matching "
                                f"ExtractedInvoiceEvent with source_sha256={source_sha256}."
                            ),
                        },
                    ],
                }
            ],
        )
        raw_text = "".join(
            block.text for block in message.content if getattr(block, "type", None) == "text"
        ).strip()
        if raw_text.startswith("```"):
            raw_text = raw_text.split("\n", 1)[1].rsplit("```", 1)[0].strip()
        return json.loads(raw_text)
