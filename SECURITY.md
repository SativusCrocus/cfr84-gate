# Security policy

## Supported status

V2.1 is an evaluation candidate. Do not expose publicly or process real invoice data until an independent review, remediation, and staging validation are complete. Report issues privately through GitHub Security advisories if available. Never post customer data, tokens or real invoices in issues.

## Implemented controls

API-key checks, tenant and facility scoping on authenticated endpoints, provider-specific webhook verification, hashed expiring tokens, conditional database token consumption, escaped HTML, constrained archive paths, SHA-256 evidence identifiers and optional R2 request signing. These controls are not a certification of isolation, immutability or replay resistance under all failure modes.

## Deployment gates

- Server-side binding lookup is implemented; restrict binding registration to trusted operators and verify realm/address ownership. Add webhook idempotency, delivery replay tracking, rate and size limits, and a queue for external effects.
- Verify authorization across all routes and roles; test concurrent token consumption and rotation/revocation against PostgreSQL. Add versioned migrations and restore testing.
- Verify QBO OAuth refresh, realm scoping and actual AP payment enforcement. Due-date deferral and account reassignment are not proof of payment blocking. Verify R2 retention and deletion restrictions against a real configured bucket; local storage is not WORM.
- Scanner quota and streaming size cap, readiness and metrics are implemented; verify proxy trust, distributed limits, complete dependency locking, vulnerability scan and secret rotation. Redact capability URLs in every access log and proxy; disable automatic deployment from unreviewed commits.
- Independently validate regulatory logic, filing dates and workbook formats; validate AI privacy, data retention, and extraction quality.
