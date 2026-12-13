<div align="center">
  <img src="docs/assets/architecture.svg" alt="Animated CFR84 Gate system architecture" width="100%" />

  # CFR84 Gate

  **Refrigerant compliance at the accounts-payable boundary.**

  [![CI](https://github.com/SativusCrocus/cfr84-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/SativusCrocus/cfr84-gate/actions/workflows/ci.yml)
  ![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
  ![Version](https://img.shields.io/badge/version-2.2.0-0d9488)
  ![License](https://img.shields.io/badge/license-MIT-64748b)

  [Quickstart](#quickstart) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Validation](#validation)
</div>

CFR84 Gate is a headless FastAPI invoice-evaluation and audit-preparation service for HVAC/R operators. It models selected provisions of EPA AIM Act 40 CFR Part 84 Subpart C and CA CARB RMP, NY DEC Part 494 and WA WAC 173-443 overlays. A standalone, no-login backfill scanner compares annualizing and rolling-average calculations and highlights potential chronic-leaker reporting obligations.


> **V2.2 staging candidate, not production-approved.** Provider interactions are tested with simulated HTTP. Due-date deferral and AP account reassignment do not prove payment blocking. R2 HEAD metadata is not proof of immutable retention. Independent legal/engineering review, provider sandbox validation and operational security checks are mandatory before statutory reliance. The supplied scanner deadline is not independently verified.

![Animated AP decision workflow](docs/assets/decision.svg)

## Web workspace (v2.2)

Open `/` or `/tools/backfill-scanner` after starting FastAPI. The responsive frontend includes a dark/light theme, synthetic 12-store demo, comparison charts, searchable results, filtered CSV export, evidence-review previews and a site-price calculator. Static assets are packaged with the Python module and require no external CDN or build chain.

Public uploads accept CSV or structured JSON containing equipment baselines and invoices. The multipart route `/tools/backfill-scanner/upload` returns per-facility results. PDF extraction is deliberately disabled here: unstructured files may contain sensitive data and do not establish equipment baselines. Authenticated ingestion remains separate. The operator checkout requires a provisioned tenant API key; no anonymous tenant creation or live onboarding is claimed. The public scanner is not an official regulatory determination.

## What's New in v2.1 (P0 / P1 / P2 Hardening)

- **P0 — Trusted Server-Side Webhook-to-Tenant Mapping**: `/webhooks/qbo` resolves `(tenant_id, facility_id)` exclusively from server-side `tenant_webhook_bindings` keyed by `realmId`; `/webhooks/inbound-email` resolves exclusively by recipient intake address. Caller-supplied `X-Tenant-Id` headers and body `tenant_id` fields are ignored; unregistered senders receive `403`.
- **P0 — QuickBooks AP Quarantine**: `QBOClient.hold_bill()` implements a sparse Bill update that quarantines `APAccountRef` to a dedicated `Compliance Hold Clearing` account, defers `DueDate` to `2099-12-31`, and embeds `RESTORE_META` in `PrivateNote` so `QBOClient.release_bill_hold()` can restore the original AP account and due date once compliance defects are resolved.
- **P0 — Cloudflare R2 Retention Check**: `ImmutableVault.verify_retention()` executes a SigV4-signed `HEAD` request checking `x-amz-meta-sha256`, `x-amz-object-lock-mode`, and `x-amz-object-lock-retain-until-date >= required_years`, exposed at `GET /facilities/{facility_id}/verify-r2-retention`.
- **P0 — Independent Regulatory Validation Protocol**: Golden boundary matrix (`docs/REGULATORY_VALIDATION_PROTOCOL.md`) and automated boundary tests (`tests/test_p0_p1_p2_controls.py`). External environmental counsel & PE sign-off remain required before production statutory reliance.
- **P1 — Concurrent PostgreSQL Security Testing**: Multi-threaded race tests verifying atomic conditional SQL `UPDATE ... WHERE token_used_at IS NULL` single-use magic-link enforcement and cross-tenant isolation (runs against `TEST_POSTGRES_URL` in CI and local SQLite).
- **P1 — Alembic Migrations**: `alembic.ini`, `alembic/env.py`, and `alembic/versions/0001_initial_cfr84_schema.py` covering all 6 tables.
- **P1 — Public Scanner Rate Limiting & Size Caps**: Sliding-window per-IP rate limiting (`429` + `Retry-After`) and strict request size / item count caps (`413` on >1MB payload, >200 circuits, or >500 invoices).
- **P1 — Locked Dependencies & Vulnerability Scanning**: the hash-checked runtime in `requirements.lock` + `.github/workflows/ci.yml` running PostgreSQL 16, Alembic upgrade/downgrade, targeted `ruff`, `pytest`, and `pip-audit`.
- **P2 — OAuth2 Token Refresh & Operational Monitoring**: `tenant_oauth_tokens` + `QBOClient.ensure_fresh_access_token()`, `/health/ready`, and Prometheus `/metrics`.
- **P2 — $49/site/month Stripe Billing**: `cfr84_gate/billing.py`, `tenant_subscriptions`, `POST /billing/checkout-session`, `GET /billing/status`, and `POST /webhooks/stripe` with `Stripe-Signature` HMAC-SHA256 verification.

## 3-Step Quickstart

```bash
# 1. Install & run migrations
pip install -e ".[dev]"
alembic upgrade head

# 2. Run the full test suite
pytest -v

# 3. Start the server (Free HAWK Scanner UI at http://localhost:8000/)
uvicorn cfr84_gate.api:app --reload
```

## Validation

Local regression tests run on SQLite; fresh SQLite migration upgrade and schema comparison passed. CI includes a PostgreSQL service and audits the exact hashed runtime lock used by Docker. See [CI runs](https://github.com/SativusCrocus/cfr84-gate/actions) for verified results.

## Deployment gates

- Provision webhook bindings through a trusted operator; the registration API does not independently establish realm/address ownership. Protect it from customer access.
- Validate native Intuit webhook format, AP quarantine/restoration and actual payment controls; verify provider retention and deletion prevention, not just response headers.
- Confirm Stripe subscription lifecycle, price ID, replay/idempotency, tenant entitlements and cancellation. Subscription enforcement is not yet implemented.
- Configure trusted reverse proxies, per-instance scanner quotas, secret protection and redaction. Validate PostgreSQL migrations and concurrency. Existing V2 databases require a separate audited migration strategy; do not run the initial revision over an existing schema or downgrade production data.
- Obtain sign-off via [regulatory validation protocol](docs/REGULATORY_VALIDATION_PROTOCOL.md).

See [security policy](SECURITY.md) and [architecture](docs/ARCHITECTURE.md).


## Dependency maintenance

Dependabot opens grouped weekly updates for the Python manifest and GitHub Actions. It does not maintain the custom `requirements.lock`. For Python dependency changes, regenerate and commit the lock before merging:

```sh
uv pip compile --universal --python-version 3.11 --no-python-downloads --generate-hashes --upgrade pyproject.toml -o requirements.lock
```

Dependency Review checks pull requests for high- and critical-severity advisories in GitHub's dependency graph. Its coverage depends on the dependencies GitHub recognizes or has been sent; it is not a scan of every entry in the custom lock. Updates are not auto-merged.
