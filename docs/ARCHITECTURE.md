# V2 architecture and trust boundaries

![Animated system architecture](assets/architecture.svg)

```mermaid
flowchart LR
  A[Provider webhook] --> B[Signature / secret verification]
  C[API key + CSV] --> D[Tenant / facility checks]
  B --> E[Hash + archive]
  E --> F{Structured JSON or PDF}
  F -->|PDF| G[Gemini then Claude escalation]
  F -->|JSON| H[Schema validation]
  G --> H
  H --> I{Invoice completeness}
  I -->|Incomplete| J[QBO note / dry run]
  I -->|Complete| K{Known circuit?}
  D --> K
  K -->|Unknown| L[Expiring baseline token]
  K -->|Known| M[Deterministic math]
  L --> M
  M --> N[(Tenant ledger + clocks)]
  N --> O[Audit ZIP / XLSX]
  N --> P[Hashed clock token]
  Q[Public backfill scanner] --> R[Stateless deterministic comparison]
```

- `security.py`: API key registry, verification functions and token helpers.
- `api.py`: FastAPI routes, scanner calculations, authorization and webhook orchestration.
- `extractor.py`: SHA-256 evidence archive, R2 SigV4 transport, Gemini/Claude escalation.
- `ap_gate.py`: invoice completeness, circuit resolution, QBO note updates, capability links, event transactions.
- `math_engine.py`: deterministic federal/state leak-rate rules; independent regulatory review required.
- `models.py` and `exporter.py`: SQLAlchemy records, audit ZIP and HAWK-oriented workbook.
- `scanner_ui.py`: browser interface for the no-login backfill calculator.

Provider signatures do not establish tenant authorization by themselves. The current tenant-routing implementation must be replaced by trusted provider/realm configuration before multi-tenant deployment. QBO note updates and R2 retention are external effects tested with mocked HTTP, not validated live. The public scanner is a separate calculation path; it does not archive a submitted invoice or create a subscription. See [SECURITY.md](../SECURITY.md).
