<div align="center">
  <img src="docs/assets/architecture.svg" alt="Animated CFR84 Gate system architecture" width="100%" />

  # CFR84 Gate

  **Refrigerant compliance at the accounts-payable boundary.**

  [![CI](https://github.com/SativusCrocus/cfr84-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/SativusCrocus/cfr84-gate/actions/workflows/ci.yml)
  ![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
  ![Version](https://img.shields.io/badge/version-2.0.0-0d9488)
  ![License](https://img.shields.io/badge/license-MIT-64748b)

  [Quickstart](#quickstart) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Tests](#validation)
</div>

CFR84 Gate is a headless FastAPI invoice-evaluation and audit-preparation service for HVAC/R operators. It models selected provisions of EPA AIM Act 40 CFR Part 84 Subpart C and CA CARB RMP, NY DEC Part 494 and WA WAC 173-443 overlays. A standalone, no-login backfill scanner compares annualizing and rolling-average calculations and highlights potential chronic-leaker reporting obligations.

> **V2 evaluation candidate — not certified or production-approved.** Regulatory deadlines, thresholds, reporting formats and provider behaviour require independent verification before reliance. The scanner's March 1, 2027 HAWK filing language is supplied by the project and is not independently validated here. Use synthetic data only until the remaining security and operational gates are closed.

## What's new in V2

| Component | V2 implementation | Verification |
|---|---|---|
| API access | API-key / Bearer authentication, tenant and facility restrictions | Local tests; authorization review still required |
| Webhooks | Intuit HMAC, Resend/Svix HMAC and timestamp window; Postmark/SES shared secrets | Local tests; provider identity-to-tenant mapping pending |
| AP integration | QBO GET SyncToken and sparse `PrivateNote` update; dry-run without credentials | Mock HTTP tests; not an enforced payment block |
| Evidence | SHA-256 archive, local disk or S3-compatible R2 SigV4 PUT/GET with optional retention headers | Mock HTTP tests; provider-side retention not proven |
| Magic links | Hashed tokens, expiry, revocation, rotation, conditional transactional consumption | Sequential tests; concurrent PostgreSQL verification pending |
| Backfill scanner | Public standalone HTML interface and deterministic calculation endpoint | Local tests; rate and size limits pending |
| Deployment | Dockerfile, Render blueprint and least-privilege CI | Deployment configuration; no live deployment claimed |

## Workflow

![Animated AP decision workflow](docs/assets/decision.svg)

AI extracts structured facts. Python validates invoice completeness, resolves equipment baselines, calculates leak rates and writes ledger entries. Exports include audit ZIPs, SHA-256 manifests and HAWK-oriented XLSX workbooks.

## Quickstart

Requires Python 3.11 or newer. Use a fresh local database for V2; existing V1 databases require a migration that is not included.

```bash
git clone https://github.com/SativusCrocus/cfr84-gate.git
cd cfr84-gate
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
export CFR84_API_KEYS_JSON='{"demo-only-key":{"tenant_id":"demo","facilities":["fac_ca_oakland_04"]}}'
export CFR84_BASE_URL='http://127.0.0.1:8000'
uvicorn cfr84_gate.api:app --host 127.0.0.1 --port 8000 --no-access-log
```

Open `http://127.0.0.1:8000/` for the scanner or `/docs` for OpenAPI. Demo credentials are placeholders, not suitable for deployment. Webhook verification defaults to enabled; configure provider secrets separately to use those endpoints.

## API surface

| Method / path | Access |
|---|---|
| `GET /health`, `GET /`, `GET /tools/backfill-scanner` | Public |
| `POST /tools/backfill-scanner` | Public calculation endpoint |
| `POST /circuits/upload-csv` | API key / facility scope |
| `POST /webhooks/qbo`, `POST /webhooks/inbound-email` | Configured provider verification |
| `GET /facilities/{facility_id}/export-audit-zip` | API key / facility scope |
| `GET /facilities/{facility_id}/export-hawk-xlsx` | API key / facility scope |
| `GET/POST /clocks/{token}/complete`, `GET/POST /baseline/{token}/confirm` | Expiring capability token |
| `POST /clocks/{clock_id}/revoke`, `POST /clocks/{clock_id}/rotate-token` | API key / facility scope |

## Deployment configuration

`Dockerfile` and `render.yaml` are included as starting points, not a deployment authorization. Use a secret manager, TLS, explicit `CFR84_BASE_URL`, a dedicated database, provider-to-tenant mapping, and separately scoped R2/QBO credentials. Disable insecure development mode and require webhook signatures. Configure `DATABASE_URL`, `CFR84_API_KEYS_JSON`, webhook verifier secrets, and optional QBO/R2 credentials via environment, never in Git.

## Validation

The supplied V2 archive passed **23 tests** locally. The publication changes add two regression tests for facility authorization and archive-path safety; **25 tests passed** locally. QBO and R2 tests use `httpx.MockTransport`, not live provider accounts. No remote CI result is claimed until Actions completes.

See [architecture and trust boundaries](docs/ARCHITECTURE.md) and [security policy](SECURITY.md) for outstanding deployment blockers. MIT licensed. This project provides decision support and is not legal advice or a regulator-approved filing tool.
