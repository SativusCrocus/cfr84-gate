"""Standalone Free March 1, 2027 EPA HAWK Backfill Scanner one-page web UI."""

from __future__ import annotations

BACKFILL_SCANNER_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Free March 1, 2027 EPA HAWK Backfill Scanner — cfr84-gate</title>
  <style>
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --danger: #f87171;
      --warn: #fbbf24;
      --ok: #34d399;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      background: rgba(248, 113, 113, 0.15);
      color: var(--danger);
      font-weight: 600;
      font-size: 0.8rem;
      letter-spacing: 0.03em;
      border: 1px solid rgba(248, 113, 113, 0.35);
    }
    h1 { font-size: 2.1rem; margin: 0.75rem 0 0.5rem; line-height: 1.15; }
    .sub { color: var(--muted); font-size: 1.05rem; max-width: 780px; margin-bottom: 1.75rem; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1.25rem; }
    @media (max-width: 820px) { .grid-2 { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.25rem;
    }
    label { display: block; font-size: 0.85rem; color: var(--muted); margin-bottom: 0.4rem; font-weight: 600; }
    textarea {
      width: 100%;
      min-height: 220px;
      background: #020617;
      color: #e2e8f0;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.75rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.82rem;
      resize: vertical;
    }
    .btn-row { display: flex; flex-wrap: wrap; gap: 0.75rem; margin-top: 1rem; }
    button {
      cursor: pointer;
      border: none;
      border-radius: 8px;
      padding: 0.7rem 1.2rem;
      font-weight: 600;
      font-size: 0.92rem;
    }
    .btn-primary { background: var(--accent); color: #0b1120; }
    .btn-primary:hover { filter: brightness(1.08); }
    .btn-secondary { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.85rem; margin: 1.5rem 0; }
    @media (max-width: 760px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
    .kpi {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.9rem 1rem;
    }
    .kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: 1.65rem; font-weight: 700; margin-top: 0.25rem; }
    table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.88rem; }
    th, td { text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }
    .pill {
      display: inline-block;
      padding: 0.15rem 0.5rem;
      border-radius: 6px;
      font-size: 0.76rem;
      font-weight: 700;
    }
    .pill-danger { background: rgba(248, 113, 113, 0.2); color: var(--danger); }
    .pill-ok { background: rgba(52, 211, 153, 0.18); color: var(--ok); }
    .pill-warn { background: rgba(251, 191, 36, 0.2); color: var(--warn); }
    .cta {
      margin-top: 2rem;
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      border: 1px solid var(--accent);
      border-radius: 14px;
      padding: 1.5rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1.25rem;
      flex-wrap: wrap;
    }
    .cta h2 { margin: 0 0 0.35rem; font-size: 1.25rem; }
    .cta p { margin: 0; color: var(--muted); max-width: 620px; font-size: 0.93rem; }
    .price { font-size: 1.4rem; font-weight: 800; color: var(--accent); }
    .notice {
      margin-top: 1.5rem;
      font-size: 0.78rem;
      color: var(--muted);
      border-top: 1px solid var(--border);
      padding-top: 1rem;
    }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <span class="badge">DEADLINE: MARCH 1, 2027 — 40 CFR § 84.106(j) CHRONIC LEAKER FILING</span>
    <h1>Free 30-Second EPA HAWK Backfill Risk Scanner</h1>
    <p class="sub">
      Built for regional supermarket chains, grocers, and cold-storage operators. Drop your 2026 HVAC service
      records below—no login required—to flag >=125% chronic-leaker circuits, lump-sum audit traps, CA/NY/WA 14-day
      repair overlays, and Annualizing vs. Rolling Average formula divergence.
    </p>

    <div class="card">
      <div class="grid-2">
        <div>
          <label for="payloadInput">Backfill Payload JSON (Circuits + 2026 Invoices)</label>
          <textarea id="payloadInput" spellcheck="false"></textarea>
        </div>
        <div>
          <label>Upload Local JSON Export (Optional)</label>
          <input type="file" id="filePicker" accept=".json" style="color:var(--muted);margin-bottom:1rem;" />
          <p style="font-size:0.86rem;color:var(--muted);margin-top:0;">
            <strong>What this free scanner checks deterministically:</strong>
          </p>
          <ul style="font-size:0.86rem;color:var(--muted);padding-left:1.2rem;">
            <li><strong>40 CFR § 84.106(l)(2) AP Completeness:</strong> Catches lump-sum refrigerant bills, missing EPA 608 cert numbers, and missing service dates.</li>
            <li><strong>Annualizing vs. Rolling Average Trap:</strong> Shows side-by-side how a 2-lb 30-day top-off hits <code>48.67%</code> Annualizing vs. <code>8.0%</code> Rolling Average.</li>
            <li><strong>March 1, 2027 HAWK Chronic Leakers:</strong> Flags any circuit at >=125% calendar-year charge loss with raw &amp; 98% purged-adjusted totals.</li>
            <li><strong>CA CARB / NY Part 494 / WA WAC 173-443:</strong> Applies strict 14-day state repair clocks and 5-year retention floors.</li>
          </ul>
          <div class="btn-row">
            <button class="btn-secondary" id="loadDemoBtn" type="button">Load Supermarket Demo Dataset</button>
            <button class="btn-primary" id="runScanBtn" type="button">Run 30-Second Risk Scan</button>
          </div>
        </div>
      </div>
    </div>

    <div id="resultsBox" class="hidden">
      <div class="kpis">
        <div class="kpi"><div class="kpi-label">Invoices Scanned</div><div class="kpi-val" id="kpiScanned">0</div></div>
        <div class="kpi"><div class="kpi-label">AP Audit Traps</div><div class="kpi-val" style="color:var(--warn)" id="kpiDefects">0</div></div>
        <div class="kpi"><div class="kpi-label">Repair Triggers Hit</div><div class="kpi-val" style="color:var(--danger)" id="kpiTriggers">0</div></div>
        <div class="kpi"><div class="kpi-label">>=125% HAWK Leakers</div><div class="kpi-val" style="color:var(--danger)" id="kpiChronic">0</div></div>
      </div>

      <div class="card" id="defectsCard" style="margin-bottom:1.25rem;">
        <h3 style="margin-top:0;">AP Completeness &amp; Lump-Sum Audit Traps (40 CFR § 84.106(l)(2))</h3>
        <div id="defectsList"></div>
      </div>

      <div class="card">
        <h3 style="margin-top:0;">Annualizing vs. Rolling Average Risk Matrix</h3>
        <table>
          <thead>
            <tr>
              <th>Service Date</th>
              <th>Circuit</th>
              <th>Annualizing %</th>
              <th>Rolling Avg %</th>
              <th>Binding Repair Due</th>
              <th>CY % (HAWK >=125%)</th>
            </tr>
          </thead>
          <tbody id="evalTableBody"></tbody>
        </table>
      </div>
    </div>

    <div class="cta">
      <div>
        <h2>Stop Auditing Messy PDF Folders Every Year</h2>
        <p>
          Forward your HVAC contractor bills to <code>site-104@ingest.cfr84.app</code> or connect QuickBooks Online.
          <strong>cfr84-gate</strong> automatically holds incomplete bills, bounces lump-sum invoices back to vendors,
          tracks 14-day/30-day clocks via zero-login magic links, and exports 1-click Audit ZIPs &amp; EPA HAWK Excel files.
        </p>
      </div>
      <div style="text-align:right;">
        <div class="price">$49 / site / month</div>
        <div style="font-size:0.8rem;color:var(--muted);margin-bottom:0.6rem;">Zero technician apps · Unlimited invoices</div>
        <a href="mailto:compliance@cfr84-gate.app?subject=Activate%20cfr84-gate%20AP%20Compliance%20Gate%20($49/site/mo)" style="display:inline-block;background:var(--accent);color:#0b1120;padding:0.7rem 1.2rem;border-radius:8px;font-weight:700;text-decoration:none;">Activate Automated AP Gate</a>
      </div>
    </div>

    <div class="notice" id="validationNotice">
      <strong>Independent Validation Notice:</strong> Deterministic calculations implement 40 CFR Part 84 Subpart C,
      CA CARB RMP, NY DEC Part 494, and WA WAC 173-443 as of December 2026. Have independent environmental/legal counsel
      verify outputs prior to submitting EPA CDX/HAWK or state RMP filings.
    </div>
  </div>

  <script>
    const DEMO_PAYLOAD = {
      facility_id: "grocer_west_04",
      has_prior_pre2026_records: false,
      circuits: [
        {
          circuit_id: "ckt_cooler_50",
          unit_identifier: "Walk-In Cooler #2",
          state_code: "TX",
          category: "COMMERCIAL_REFRIGERATION",
          full_charge_lbs: 50.0,
          refrigerant: "R-448A",
          method_locked: "ROLLING_AVERAGE"
        },
        {
          circuit_id: "ckt_rack_a_55",
          unit_identifier: "Rack A MedTemp",
          state_code: "CA",
          category: "COMMERCIAL_REFRIGERATION",
          full_charge_lbs: 55.0,
          refrigerant: "R-404A",
          method_locked: "ROLLING_AVERAGE"
        }
      ],
      invoices: [
        {
          source_sha256: "1111111111111111111111111111111111111111111111111111111111111111",
          vendor_name: "Bay Area Mechanical LLC",
          invoice_number: "INV-4821",
          service_date: null,
          epa_608_cert_number: null,
          is_lump_sum_refrigerant_suspected: true,
          extraction_confidence: 0.86,
          line_events: [{ event_type: "REFRIGERANT_ADDITION", raw_unit_identifier: "Rack A MedTemp", lbs_added: null, refrigerant_ashrae_code: null }]
        },
        {
          source_sha256: "2222222222222222222222222222222222222222222222222222222222222222",
          vendor_name: "Lone Star Cold Chain",
          invoice_number: "INV-2026-0501",
          service_date: "2026-05-01",
          epa_608_cert_number: "EPA-608-UNIV-88412",
          is_lump_sum_refrigerant_suspected: false,
          extraction_confidence: 0.98,
          line_events: [{ event_type: "REFRIGERANT_ADDITION", raw_unit_identifier: "Walk-In Cooler #2", refrigerant_ashrae_code: "R-448A", lbs_added: 2.0 }]
        },
        {
          source_sha256: "3333333333333333333333333333333333333333333333333333333333333333",
          vendor_name: "Lone Star Cold Chain",
          invoice_number: "INV-2026-0531",
          service_date: "2026-05-31",
          epa_608_cert_number: "EPA-608-UNIV-88412",
          is_lump_sum_refrigerant_suspected: false,
          extraction_confidence: 0.98,
          line_events: [{ event_type: "REFRIGERANT_ADDITION", raw_unit_identifier: "Walk-In Cooler #2", refrigerant_ashrae_code: "R-448A", lbs_added: 2.0 }]
        },
        {
          source_sha256: "4444444444444444444444444444444444444444444444444444444444444444",
          vendor_name: "Pacific Coast Refrigeration",
          invoice_number: "INV-CA-9910",
          service_date: "2026-10-12",
          epa_608_cert_number: "EPA-608-UNIV-55109",
          is_lump_sum_refrigerant_suspected: false,
          extraction_confidence: 0.97,
          line_events: [{ event_type: "REFRIGERANT_ADDITION", raw_unit_identifier: "Rack A MedTemp", refrigerant_ashrae_code: "R-404A", lbs_added: 72.0 }]
        }
      ]
    };

    const payloadEl = document.getElementById("payloadInput");
    payloadEl.value = JSON.stringify(DEMO_PAYLOAD, null, 2);

    document.getElementById("loadDemoBtn").addEventListener("click", () => {
      payloadEl.value = JSON.stringify(DEMO_PAYLOAD, null, 2);
    });

    document.getElementById("filePicker").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (file) payloadEl.value = await file.text();
    });

    document.getElementById("runScanBtn").addEventListener("click", async () => {
      let body;
      try {
        body = JSON.parse(payloadEl.value);
      } catch (err) {
        alert("Invalid JSON payload: " + err.message);
        return;
      }
      const res = await fetch("/tools/backfill-scanner", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      if (!res.ok) {
        alert("Scan failed (" + res.status + "): " + await res.text());
        return;
      }
      const data = await res.json();
      document.getElementById("resultsBox").classList.remove("hidden");
      document.getElementById("kpiScanned").textContent = data.invoices_scanned;
      document.getElementById("kpiDefects").textContent = data.incomplete_invoices.length;
      document.getElementById("kpiChronic").textContent = data.chronic_leaker_circuits_125pct.length;

      const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      })[ch]);
      let triggers = 0;
      const tbody = document.getElementById("evalTableBody");
      tbody.innerHTML = "";
      for (const ev of data.evaluations) {
        const ann = ev.annualizing;
        const roll = ev.rolling_average;
        if (ann.federal_exceeded || roll.federal_exceeded || roll.state_repair_triggered) triggers++;
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td>${esc(ev.service_date)}</td>
          <td><code>${esc(ev.circuit_id)}</code></td>
          <td><span class="pill ${ann.federal_exceeded ? 'pill-danger' : 'pill-ok'}">${esc(ann.leak_rate_pct)}%</span></td>
          <td><span class="pill ${roll.federal_exceeded ? 'pill-danger' : 'pill-ok'}">${esc(roll.leak_rate_pct)}%</span></td>
          <td>${esc(roll.binding_repair_due || ann.binding_repair_due || 'None')}</td>
          <td><span class="pill ${roll.chronic_125_flag ? 'pill-danger' : 'pill-ok'}">${esc(roll.cy_raw_cumulative_pct)}% ${roll.chronic_125_flag ? '(HAWK 2027-03-01)' : ''}</span></td>
        `;
        tbody.appendChild(tr);
      }
      document.getElementById("kpiTriggers").textContent = triggers;

      const defectsList = document.getElementById("defectsList");
      if (data.incomplete_invoices.length === 0) {
        defectsList.innerHTML = '<span class="pill pill-ok">No incomplete or lump-sum invoices detected</span>';
      } else {
        defectsList.innerHTML = data.incomplete_invoices.map(d =>
          `<div style="margin-bottom:0.65rem;"><strong>${esc(d.invoice_number)}</strong> (${esc(d.vendor_name)}): <span class="pill pill-warn">${esc(d.defects.length)} defects</span><ul style="margin:0.25rem 0 0 1.2rem;color:var(--muted);font-size:0.84rem;">${d.defects.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`
        ).join("");
      }
    });
  </script>
</body>
</html>
"""
