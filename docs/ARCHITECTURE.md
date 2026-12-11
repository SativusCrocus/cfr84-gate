# V2.1 architecture and trust boundaries

![Animated system architecture](assets/architecture.svg)

```mermaid
flowchart LR
  A[Provider webhook] --> B[Signature / secret verification]
  C[API key + CSV] --> D[Tenant / facility checks]
  B --> S[Trusted binding lookup]
  S --> E[Hash + archive]
  E --> F{Structured JSON or PDF}
  F -->|PDF| G[Gemini then Claude escalation]
  F -->|JSON| H[Schema validation]
  G --> H
  H --> I{Invoice completeness}
  I -->|Incomplete| J[QBO quarantine / dry run]
  I -->|Complete| K{Known circuit?}
  D --> K
  K -->|Unknown| L[Expiring baseline token]
  K -->|Known| M[Deterministic math]
  L --> M
  M --> N[(Tenant ledger + clocks)]
  N --> O[Audit ZIP / XLSX]
  N --> P[Hashed clock token]
  Q[Public backfill scanner] --> T[Request cap and quota]
  T --> R[Stateless deterministic comparison]
  U[Stripe signed webhook] --> V[(Subscription records)]
  W[QBO OAuth refresh] --> J
  N --> X[R2 retention HEAD check]
```

- `security.py`: API key registry, verification functions and token helpers.
- `api.py`: FastAPI routes, scanner calculations, authorization and webhook orchestration.
- `extractor.py`: SHA-256 evidence archive, R2 SigV4 transport, Gemini/Claude escalation.
- `ap_gate.py`: invoice completeness, circuit resolution, QBO note updates, capability links, event transactions.
- `math_engine.py`: deterministic federal/state leak-rate rules; independent regulatory review required.
- `models.py` and `exporter.py`: SQLAlchemy records, audit ZIP and HAWK-oriented workbook.
- `scanner_ui.py`: browser interface for the no-login backfill calculator.

Provider signatures are followed by a server-side realm/address binding lookup. Operator provisioning must verify ownership before registration. QBO quarantine, R2 retention and Stripe billing are simulated in local tests, not independently validated live. A Stripe subscription record is not an enforced entitlement. The public scanner does not archive submitted invoices. See [SECURITY.md](../SECURITY.md).
