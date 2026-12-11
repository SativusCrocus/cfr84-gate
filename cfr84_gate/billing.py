"""Stripe subscription billing client ($49/site/month) using lightweight httpx (zero extra SDK)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from sqlalchemy.orm import Session

from cfr84_gate.models import TenantSubscription, utcnow

DEFAULT_PRICE_CENTS = 4900  # $49/site/month


@dataclass
class StripeBillingClient:
    api_key: Optional[str] = None
    price_id: Optional[str] = None
    api_base: str = "https://api.stripe.com/v1"
    http_client: Optional[httpx.Client] = None

    @classmethod
    def from_env(cls, http_client: Optional[httpx.Client] = None) -> "StripeBillingClient":
        return cls(
            api_key=os.getenv("STRIPE_API_KEY"),
            price_id=os.getenv("STRIPE_PRICE_ID_49_SITE_MO", "price_cfr84_49_site_mo"),
            http_client=http_client,
        )

    @property
    def is_live_configured(self) -> bool:
        return bool(self.api_key)

    def create_checkout_session(
        self,
        tenant_id: str,
        site_quantity: int,
        success_url: str,
        cancel_url: str,
        customer_email: Optional[str] = None,
    ) -> dict[str, Any]:
        if site_quantity < 1:
            raise ValueError("site_quantity must be >= 1.")

        monthly_total_usd = (site_quantity * DEFAULT_PRICE_CENTS) / 100.0
        if not self.api_key:
            return {
                "mode": "DRY_RUN",
                "tenant_id": tenant_id,
                "plan_code": "ap_gate_49_site_mo",
                "site_quantity": site_quantity,
                "monthly_total_usd": monthly_total_usd,
                "checkout_url": f"{success_url}?mock_checkout=1&tenant_id={tenant_id}&qty={site_quantity}",
            }

        form_data: dict[str, str] = {
            "mode": "subscription",
            "line_items[0][price]": self.price_id or "price_cfr84_49_site_mo",
            "line_items[0][quantity]": str(site_quantity),
            "success_url": success_url,
            "cancel_url": cancel_url,
            "client_reference_id": tenant_id,
            "metadata[tenant_id]": tenant_id,
            "metadata[plan_code]": "ap_gate_49_site_mo",
        }
        if customer_email:
            form_data["customer_email"] = customer_email

        client = self.http_client or httpx.Client(timeout=15.0)
        close_after = self.http_client is None
        try:
            resp = client.post(
                f"{self.api_base.rstrip('/')}/checkout/sessions",
                auth=(self.api_key, ""),
                data=form_data,
            )
            resp.raise_for_status()
            payload = resp.json()
            return {
                "mode": "LIVE",
                "session_id": payload.get("id"),
                "checkout_url": payload.get("url"),
                "tenant_id": tenant_id,
                "site_quantity": site_quantity,
                "monthly_total_usd": monthly_total_usd,
            }
        finally:
            if close_after:
                client.close()


def apply_stripe_webhook_event(session: Session, event: dict[str, Any]) -> dict[str, Any]:
    """Synchronize tenant_subscriptions from verified Stripe subscription lifecycle webhooks."""
    etype = event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    meta = obj.get("metadata") or {}
    tenant_id = meta.get("tenant_id") or obj.get("client_reference_id")
    if not tenant_id:
        return {"status": "IGNORED_NO_TENANT", "event_type": etype}

    sub = session.get(TenantSubscription, tenant_id)
    if not sub:
        sub = TenantSubscription(
            tenant_id=tenant_id,
            plan_code="ap_gate_49_site_mo",
            unit_price_cents=DEFAULT_PRICE_CENTS,
            site_quantity=1,
            status="TRIALING",
        )
        session.add(sub)

    if etype == "checkout.session.completed":
        sub.stripe_customer_id = obj.get("customer") or sub.stripe_customer_id
        sub.stripe_subscription_id = obj.get("subscription") or sub.stripe_subscription_id
        if "site_quantity" in meta:
            sub.site_quantity = int(meta["site_quantity"])
        sub.status = "ACTIVE"
        sub.updated_at = utcnow()
    elif etype in ("customer.subscription.created", "customer.subscription.updated"):
        sub.stripe_customer_id = obj.get("customer") or sub.stripe_customer_id
        sub.stripe_subscription_id = obj.get("id") or sub.stripe_subscription_id
        items = (obj.get("items") or {}).get("data") or []
        if items and items[0].get("quantity"):
            sub.site_quantity = int(items[0]["quantity"])
        raw_status = str(obj.get("status", "active")).upper()
        sub.status = raw_status
        period_end = obj.get("current_period_end")
        if period_end:
            sub.current_period_end = datetime.fromtimestamp(int(period_end), tz=timezone.utc)
        sub.updated_at = utcnow()
    elif etype == "customer.subscription.deleted":
        sub.status = "CANCELED"
        sub.updated_at = utcnow()
    else:
        return {"status": "IGNORED_EVENT_TYPE", "event_type": etype}

    session.commit()
    return {
        "status": "UPDATED",
        "tenant_id": sub.tenant_id,
        "subscription_status": sub.status,
        "site_quantity": sub.site_quantity,
        "monthly_total_usd": (sub.site_quantity * sub.unit_price_cents) / 100.0,
    }
