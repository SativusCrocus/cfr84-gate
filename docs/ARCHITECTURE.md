# Architecture and trust boundaries

Based on the supplied Python implementation; source publication is pending.

```mermaid
flowchart LR
 A[Invoice] --> B[Hash and archive]
 B --> C{Input type}
 C -->|JSON| F[Schema validation]
 C -->|PDF| D[Gemini]
 D -->|Escalate| E[Claude]
 D -->|No escalation| F
 E --> F
 F --> G{Completeness}
 G -->|Defects| H[HOLD_COMPLIANCE]
 G -->|Complete| I{Circuit resolution}
 I -->|Unknown| J[Baseline confirmation]
 I -->|Known| K[Deterministic math]
 K --> L[(Ledger and clocks)]
 H --> L
 J --> L
 L --> M[Audit ZIP and XLSX]
```

The extractor archives original bytes before parsing. Escalation occurs below confidence 0.92, on suspected lump-sum billing, or on line-item arithmetic mismatch. AI extracts; Python calculates. QBO action payloads do not execute live bill updates. The current vault writes to local disk; R2 settings do not implement object upload. Before deployment, verify rules, provider integration, authentication, tenant isolation, durable retention, token expiry and reporting templates.
