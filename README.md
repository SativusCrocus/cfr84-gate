<div align="center">
<img src="docs/assets/architecture.svg" alt="Animated system architecture" width="100%" />
</div>

# cfr84-gate

**Refrigerant compliance, at the accounts-payable boundary.**

Headless invoice validation, deterministic leak-rate calculation and evidence-led audit preparation for HVAC/R operators.

> **Repository bootstrap:** the documentation is being published first. The complete tested Python implementation and CI workflow are in the accompanying local project archive and are not yet on this branch.

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white) ![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white) ![MIT declared](https://img.shields.io/badge/license-MIT-64748b)

## Why this exists

Refrigerant evidence often enters a business as contractor invoices, while compliance obligations live in a separate operational workflow. cfr84-gate connects those workflows: archive evidence, identify missing fields, resolve equipment baselines, calculate leak-rate obligations and generate auditable decisions before an AP integration acts on a bill.

The implementation models selected requirements of EPA 40 CFR Part 84 Subpart C and CA CARB RMP, NY DEC Part 494 and WA WAC 173-443 overlays. It is decision support, not legal certification.

## Architecture

| Layer | Implementation | Responsibility |
| --- | --- | --- |
| Ingress | api.py | FastAPI, CSV baselines, email and QBO-shaped webhooks |
| Evidence | extractor.py | SHA-256 before parsing; local content-addressed archive |
| Extraction | extractor.py, schemas.py | JSON fast path; Gemini tier 1; Claude escalation; Pydantic validation |
| Decision | ap_gate.py, math_engine.py | Completeness, circuit resolution, deterministic calculations and clocks |
| Persistence | models.py | SQLAlchemy circuits, event ledger and compliance clocks |
| Outputs | exporter.py | Audit ZIP, SHA-256 manifest, arithmetic CSV and XLSX |

![Animated AP decision workflow](docs/assets/decision.svg)

[Engineering architecture and trust boundaries](docs/ARCHITECTURE.md) · [Security policy](SECURITY.md)

## Deployment boundaries

Local evaluation only until hardened. The current API lacks comprehensive authentication, tenant authorization and webhook signature verification. QBO hold responses are action payloads rather than live Intuit updates. The evidence archive is local, not independently enforced WORM storage. Live providers, PostgreSQL deployment and regulatory acceptance require additional validation.

The supplied project passed 17 tests locally; no remote CI result is claimed.
