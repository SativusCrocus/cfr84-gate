"""Deterministic 40 CFR Part 84 Subpart C + CA/NY/WA state overlay compliance engine.

Pure deterministic Python — zero LLM calls, zero floating-point ambiguity in statutory gates.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Optional

Method = Literal["ANNUALIZING", "ROLLING_AVERAGE"]
Category = Literal["IPR", "COMMERCIAL_REFRIGERATION", "COMFORT_COOLING", "OTHER"]

FEDERAL_THRESHOLDS: dict[str, float] = {
    "IPR": 30.0,
    "COMMERCIAL_REFRIGERATION": 20.0,
    "COMFORT_COOLING": 10.0,
    "OTHER": 10.0,
}

# State RMP overlays (binding repair clock = min(federal_due, state_due)).
# CA CARB RMP mandates strict > 50 lbs, 100-yr GWP >= 150, 0% trigger, 14-day repair, 5-yr retention.
# NY DEC Part 494 mandates >= 50 lbs, 20-yr GWP >= 10, 14-day repair, 5-yr retention.
# WA WAC 173-443 mandates >= 50 lbs, 100-yr GWP >= 150, 0% repair trigger + Ecology notification thresholds, 14-day repair, 5-yr retention.
STATE_OVERRIDES: dict[str, dict[str, Any]] = {
    "CA": {
        "jurisdiction_code": "CA_CARB_RMP_17CCR95380",
        "min_lbs": 50.0,
        "strict_gt": True,
        "gwp_field": "gwp_100",
        "min_gwp": 150.0,
        "repair_days": 14,
        "zero_pct_trigger": True,
        "retention_yrs": 5,
    },
    "NY": {
        "jurisdiction_code": "NY_DEC_PART_494",
        "min_lbs": 50.0,
        "strict_gt": False,
        "gwp_field": "gwp_20",
        "min_gwp": 10.0,
        "repair_days": 14,
        "zero_pct_trigger": False,
        "retention_yrs": 5,
    },
    "WA": {
        "jurisdiction_code": "WA_WAC_173_443",
        "min_lbs": 50.0,
        "strict_gt": False,
        "gwp_field": "gwp_100",
        "min_gwp": 150.0,
        "repair_days": 14,
        "zero_pct_trigger": True,
        "retention_yrs": 5,
        "notify_pct": {
            "COMMERCIAL_REFRIGERATION": 16.0,
            "IPR": 24.0,
            "COMFORT_COOLING": 8.0,
            "OTHER": 8.0,
        },
    },
}

_DATA_PATH = Path(__file__).parent / "data" / "refrigerants.json"


@lru_cache(maxsize=1)
def load_refrigerant_catalog() -> dict[str, dict[str, Any]]:
    with _DATA_PATH.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    return payload["refrigerants"]


def lookup_refrigerant(ashrae_code: str) -> dict[str, Any]:
    """Case- and hyphen-insensitive lookup into the built-in EPA GWP catalog."""
    catalog = load_refrigerant_catalog()
    normalized = ashrae_code.strip().upper().replace(" ", "")
    if not normalized.startswith("R-") and normalized.startswith("R"):
        normalized = f"R-{normalized[1:]}"
    for key, val in catalog.items():
        if key.upper() == normalized:
            return val
    raise KeyError(f"Unknown ASHRAE refrigerant code: {ashrae_code!r}")


def add_years_safe(start_date: date, years: int) -> date:
    """Add calendar years while clamping Feb 29 to Feb 28 on non-leap years."""
    target_year = start_date.year + years
    try:
        return date(target_year, start_date.month, start_date.day)
    except ValueError:
        return date(target_year, 2, 28)


@dataclass(frozen=True)
class CircuitBaseline:
    circuit_id: str
    state_code: str
    category: Category
    full_charge_lbs: float
    gwp_100: float
    gwp_20: float
    is_regulated_hfc: bool
    method: Method
    needs_ipr_shutdown: bool = False
    is_ods_only: bool = False
    install_date: Optional[date] = None


def is_ald_required(ckt: CircuitBaseline) -> bool:
    """40 CFR § 84.108: ALD applies strictly to Commercial Refrigeration & IPR >= 1,500 lbs installed >= 2017-01-01."""
    if ckt.is_ods_only:
        return False
    if ckt.category not in ("COMMERCIAL_REFRIGERATION", "IPR"):
        return False
    if ckt.full_charge_lbs < 1500.0:
        return False
    if not (ckt.is_regulated_hfc or ckt.gwp_100 > 53.0):
        return False
    if ckt.install_date is None or ckt.install_date < date(2017, 1, 1):
        return False
    return True


def compute_rolling_window_start(
    service_date: date,
    last_passed_followup_date: Optional[date] = None,
    paired_initial_verification_date: Optional[date] = None,
) -> tuple[date, bool]:
    """Return (window_start_date, was_reset_by_followup).

    Under 40 CFR § 84.106(b)(2), the Rolling Average lookback window is the shorter of:
      - 365 calendar days preceding service_date, OR
      - Days elapsed since the most recent passed FOLLOWUP_VERIFICATION_TEST (must be within
        10 days of the paired initial verification test if provided).
    """
    default_start = service_date - timedelta(days=365)
    if last_passed_followup_date is None or last_passed_followup_date > service_date:
        return default_start, False

    if paired_initial_verification_date is not None:
        gap = (last_passed_followup_date - paired_initial_verification_date).days
        if gap < 0 or gap > 10:
            # Follow-up occurred outside the statutory 10-day window; does not reset Rolling Average.
            return default_start, False

    if last_passed_followup_date > default_start:
        return last_passed_followup_date, True
    return default_start, False


def validate_completeness(event: dict[str, Any]) -> list[str]:
    """AP Gate: Return statutory 40 CFR § 84.106(l)(2) defects to bounce back to vendor."""
    defects: list[str] = []

    if event.get("is_lump_sum_refrigerant_suspected"):
        defects.append(
            "Lump-sum refrigerant billing detected; itemize exact lbs added/recovered and ASHRAE refrigerant code."
        )

    if not event.get("service_date"):
        defects.append("Missing service_date (distinct from invoice_date).")

    if not event.get("epa_608_cert_number"):
        defects.append("Missing technician EPA Section 608 certification number.")

    line_events = event.get("line_events") or []
    if not line_events:
        defects.append("No itemized HVAC/R service line events found on invoice.")

    for idx, line in enumerate(line_events):
        etype = line.get("event_type")
        if etype == "REFRIGERANT_ADDITION":
            lbs = line.get("lbs_added")
            if lbs is None or lbs <= 0:
                defects.append(f"Line {idx}: Missing exact lbs_added (> 0).")
            if not line.get("refrigerant_ashrae_code"):
                defects.append(f"Line {idx}: Missing ASHRAE refrigerant type.")
        elif etype in ("INITIAL_VERIFICATION_TEST", "FOLLOWUP_VERIFICATION_TEST"):
            if line.get("verification_test_passed") is None or not line.get("verification_test_method"):
                defects.append(
                    f"Line {idx}: Verification test requires both verification_test_method and pass/fail result."
                )

    return defects


def evaluate_addition(
    ckt: CircuitBaseline,
    service_date: date,
    lbs_added: float,
    prior_add_date: Optional[date],
    prior_window_lbs_list: list[float],
    cy_total_lbs_incl_this: float,
    has_prior_pre2026_records: bool = False,
    excluded_event: bool = False,
    event_type: str = "REFRIGERANT_ADDITION",
    linked_seasonal_removal_id: Optional[str] = None,
    lbs_purged_destroyed_98pct: float = 0.0,
    cy_purged_destroyed_lbs_incl_this: Optional[float] = None,
) -> dict[str, Any]:
    """Evaluate a refrigerant addition event under 40 CFR § 84.106 and CA/NY/WA state overlays."""
    # 1. Applicability Gates (Federal 40 CFR § 84.106(a) + State Overlays)
    fed_covered = (
        not ckt.is_ods_only
        and ckt.full_charge_lbs >= 15.0
        and (ckt.is_regulated_hfc or ckt.gwp_100 > 53.0)
    )

    state_rule = STATE_OVERRIDES.get(ckt.state_code.upper())
    state_active = False
    if state_rule:
        charge_ok = (
            ckt.full_charge_lbs > state_rule["min_lbs"]
            if state_rule["strict_gt"]
            else ckt.full_charge_lbs >= state_rule["min_lbs"]
        )
        gwp_val = getattr(ckt, state_rule["gwp_field"])
        state_active = charge_ok and (gwp_val >= state_rule["min_gwp"])

    jurisdictions_applied: list[str] = []
    if fed_covered:
        jurisdictions_applied.append("US_EPA_40CFR84_SUBPART_C")
    if state_active and state_rule:
        jurisdictions_applied.append(state_rule["jurisdiction_code"])

    # Seasonal variance exclusion (§ 84.106(l)(12)) applies ONLY when paired with linked_seasonal_removal_id.
    seasonal_excluded = (
        event_type == "SEASONAL_VARIANCE_ADDITION" and bool(linked_seasonal_removal_id)
    )
    skip_calc = excluded_event or seasonal_excluded

    retention_yrs = state_rule["retention_yrs"] if state_active and state_rule else 3
    retention_until = add_years_safe(service_date, retention_yrs).isoformat()

    if (not fed_covered and not state_active) or skip_calc:
        return {
            "in_scope": fed_covered or state_active,
            "federal_covered": fed_covered,
            "state_active": state_active,
            "jurisdictions_applied": jurisdictions_applied,
            "calculation_skipped": skip_calc,
            "seasonal_variance_excluded": seasonal_excluded,
            "retention_until": retention_until,
            "ald_required": is_ald_required(ckt),
        }

    # Purged & destroyed >= 98% exclusion (§ 84.106(k)) reduces net addition for annual leak-rate math.
    purged_this = max(float(lbs_purged_destroyed_98pct or 0.0), 0.0)
    net_lbs_added = max(lbs_added - purged_this, 0.0)

    # 2. Facility-Locked Leak Rate Calculation (40 CFR § 84.102 & § 84.106(b)(1)-(2))
    transition_rule_applied = False
    effective_days: Optional[int] = None
    if ckt.method == "ANNUALIZING":
        if prior_add_date is None and not has_prior_pre2026_records:
            # 89 FR 82724 transition rule: substitute 365 days on first 2026 event ONLY when no prior records exist.
            effective_days = 365
            transition_rule_applied = True
        else:
            delta = (service_date - prior_add_date).days if prior_add_date else 365
            effective_days = min(max(delta, 1), 365)
        leak_rate_pct = (net_lbs_added / ckt.full_charge_lbs) * (365.0 / effective_days) * 100.0
        window_total_lbs = net_lbs_added
    else:
        # ROLLING_AVERAGE (caller filters prior_window_lbs_list to min(365d, since last passed followup))
        window_total_lbs = sum(prior_window_lbs_list) + net_lbs_added
        leak_rate_pct = (window_total_lbs / ckt.full_charge_lbs) * 100.0

    # 3. Thresholds & Strictest Binding Repair Clock
    fed_threshold = FEDERAL_THRESHOLDS[ckt.category]
    fed_exceeded = fed_covered and (leak_rate_pct > fed_threshold)
    fed_days = 120 if (ckt.category == "IPR" and ckt.needs_ipr_shutdown) else 30
    federal_repair_due = (service_date + timedelta(days=fed_days)) if fed_exceeded else None

    state_repair_triggered = False
    state_repair_due: Optional[date] = None
    if state_active and state_rule:
        if state_rule.get("zero_pct_trigger") and lbs_added > 0:
            state_repair_triggered = True
        elif fed_exceeded:
            state_repair_triggered = True
        if state_repair_triggered:
            state_repair_due = service_date + timedelta(days=state_rule["repair_days"])

    binding_due: Optional[date] = None
    if federal_repair_due and state_repair_due:
        binding_due = min(federal_repair_due, state_repair_due)
    elif federal_repair_due:
        binding_due = federal_repair_due
    elif state_repair_due:
        binding_due = state_repair_due

    wa_notify = bool(
        state_active
        and ckt.state_code.upper() == "WA"
        and state_rule is not None
        and leak_rate_pct >= state_rule["notify_pct"][ckt.category]
    )

    # 4. Chronic Leaker Check (§ 84.106(j): >= 125% calendar-year full charge -> HAWK by March 1)
    # Store raw and exclusion-adjusted totals side-by-side for audit transparency.
    cy_purged_total = (
        max(float(cy_purged_destroyed_lbs_incl_this), 0.0)
        if cy_purged_destroyed_lbs_incl_this is not None
        else purged_this
    )
    cy_raw_pct = (cy_total_lbs_incl_this / ckt.full_charge_lbs) * 100.0
    cy_adjusted_lbs = max(cy_total_lbs_incl_this - cy_purged_total, 0.0)
    cy_adjusted_pct = (cy_adjusted_lbs / ckt.full_charge_lbs) * 100.0

    chronic_raw_flag = fed_covered and (cy_raw_pct >= 125.0)
    chronic_adjusted_flag = fed_covered and (cy_adjusted_pct >= 125.0)

    inspection_cadence: Literal["NONE", "ANNUAL", "QUARTERLY"] = "NONE"
    if fed_exceeded:
        if ckt.category in ("IPR", "COMMERCIAL_REFRIGERATION") and ckt.full_charge_lbs >= 500.0:
            inspection_cadence = "QUARTERLY"
        else:
            inspection_cadence = "ANNUAL"

    return {
        "in_scope": True,
        "federal_covered": fed_covered,
        "state_active": state_active,
        "jurisdictions_applied": jurisdictions_applied,
        "calculation_skipped": False,
        "seasonal_variance_excluded": False,
        "method_locked": ckt.method,
        "effective_days": effective_days,
        "transition_rule_applied": transition_rule_applied,
        "lbs_added_raw": round(lbs_added, 4),
        "lbs_purged_destroyed_98pct": round(purged_this, 4),
        "lbs_added_net": round(net_lbs_added, 4),
        "lbs_added_window_total": round(window_total_lbs, 4),
        "leak_rate_pct": round(leak_rate_pct, 2),
        "federal_threshold_pct": fed_threshold,
        "federal_exceeded": fed_exceeded,
        "state_repair_triggered": state_repair_triggered,
        "wa_state_notification_triggered": wa_notify,
        "federal_repair_due": federal_repair_due.isoformat() if federal_repair_due else None,
        "state_repair_due": state_repair_due.isoformat() if state_repair_due else None,
        "binding_repair_due": binding_due.isoformat() if binding_due else None,
        "inspection_cadence": inspection_cadence,
        "cy_cumulative_pct": round(cy_raw_pct, 2),
        "cy_raw_cumulative_pct": round(cy_raw_pct, 2),
        "cy_adjusted_cumulative_pct": round(cy_adjusted_pct, 2),
        "chronic_125_flag": chronic_raw_flag,
        "chronic_125_adjusted_flag": chronic_adjusted_flag,
        "chronic_hawk_report_due": f"{service_date.year + 1}-03-01" if chronic_raw_flag else None,
        "retention_until": retention_until,
        "ald_required": is_ald_required(ckt),
    }
