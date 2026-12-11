"""Comprehensive pytest suite verifying every 40 CFR Part 84 Subpart C & CA/NY/WA regulatory trap."""

from __future__ import annotations

from datetime import date

import pytest

from cfr84_gate.math_engine import (
    CircuitBaseline,
    compute_rolling_window_start,
    evaluate_addition,
    is_ald_required,
    lookup_refrigerant,
    validate_completeness,
)


def _make_circuit(**overrides) -> CircuitBaseline:
    ref = lookup_refrigerant(overrides.pop("refrigerant", "R-404A"))
    defaults = dict(
        circuit_id="ckt_test_01",
        state_code="TX",
        category="COMMERCIAL_REFRIGERATION",
        full_charge_lbs=50.0,
        gwp_100=ref["gwp_100"],
        gwp_20=ref["gwp_20"],
        is_regulated_hfc=ref["is_regulated_hfc"],
        method="ROLLING_AVERAGE",
        needs_ipr_shutdown=False,
        is_ods_only=ref["is_ods_only"],
        install_date=date(2022, 1, 15),
    )
    defaults.update(overrides)
    return CircuitBaseline(**defaults)


# --- 1. Applicability Gates & Exemptions ---


def test_federal_15lb_floor_and_circuit_split_exemption():
    """Two independent 12-lb circuits are exempt; a 15.0-lb circuit is covered."""
    exempt = _make_circuit(full_charge_lbs=12.0, state_code="TX")
    res_exempt = evaluate_addition(exempt, date(2026, 6, 1), 3.0, None, [], 3.0)
    assert res_exempt["in_scope"] is False
    assert res_exempt["federal_covered"] is False

    covered = _make_circuit(full_charge_lbs=15.0, state_code="TX")
    res_covered = evaluate_addition(covered, date(2026, 6, 1), 3.5, None, [], 3.5)
    assert res_covered["in_scope"] is True
    assert res_covered["federal_covered"] is True
    assert res_covered["federal_exceeded"] is True  # 23.33% > 20%
    assert res_covered["binding_repair_due"] == "2026-07-01"  # 30 days
    assert res_covered["retention_until"] == "2029-06-01"  # 3 years


def test_solely_ods_r22_and_low_gwp_r744_exempt_from_subpart_c():
    """R-22 (solely ODS) and R-744 (CO2, GWP 1 <= 53) are exempt from 40 CFR 84 Subpart C."""
    r22 = _make_circuit(refrigerant="R-22", full_charge_lbs=100.0, state_code="TX")
    res_r22 = evaluate_addition(r22, date(2026, 6, 1), 25.0, None, [], 25.0)
    assert res_r22["federal_covered"] is False
    assert res_r22["in_scope"] is False

    co2 = _make_circuit(refrigerant="R-744", full_charge_lbs=200.0, state_code="CA")
    res_co2 = evaluate_addition(co2, date(2026, 6, 1), 50.0, None, [], 50.0)
    assert res_co2["in_scope"] is False


def test_ipr_120_day_shutdown_repair_window_and_quarterly_inspection():
    """IPR >= 500 lbs with needs_ipr_shutdown=True gets 120-day repair clock & QUARTERLY inspections."""
    ipr = _make_circuit(
        category="IPR",
        full_charge_lbs=600.0,
        state_code="TX",
        needs_ipr_shutdown=True,
    )
    res = evaluate_addition(ipr, date(2026, 4, 1), 190.0, None, [], 190.0)
    assert res["leak_rate_pct"] == 31.67
    assert res["federal_threshold_pct"] == 30.0
    assert res["federal_exceeded"] is True
    assert res["binding_repair_due"] == "2026-07-30"  # 120 days
    assert res["inspection_cadence"] == "QUARTERLY"


# --- 2. State Overlays (CA CARB RMP, NY Part 494, WA WAC 173-443) ---


def test_ca_carb_strict_gt_50lb_and_zero_pct_trigger():
    """CA CARB RMP applies strictly at > 50.0 lbs (not == 50.0 lbs) with 0% trigger, 14d repair, 5-yr retention."""
    ca_exact_50 = _make_circuit(state_code="CA", full_charge_lbs=50.0, refrigerant="R-404A")
    res_50 = evaluate_addition(ca_exact_50, date(2026, 8, 14), 2.0, None, [], 2.0)
    assert res_50["state_active"] is False
    assert res_50["binding_repair_due"] is None  # 4% <= 20% fed, CA not active
    assert res_50["retention_until"] == "2029-08-14"  # 3-yr federal

    ca_55 = _make_circuit(state_code="CA", full_charge_lbs=55.0, refrigerant="R-404A")
    # 2 lbs on 55 lbs = 3.64% (below 20% federal, but CA 0% trigger forces 14-day repair!)
    res_55 = evaluate_addition(ca_55, date(2026, 8, 14), 2.0, None, [], 2.0)
    assert res_55["state_active"] is True
    assert res_55["federal_exceeded"] is False
    assert res_55["state_repair_triggered"] is True
    assert res_55["binding_repair_due"] == "2026-08-28"  # 14 days
    assert res_55["retention_until"] == "2031-08-14"  # 5 years


def test_ca_carb_binding_min_of_federal_and_state():
    """When both Federal (30d) and CA (14d) fire, binding_repair_due = min(federal, state) = 14d."""
    ca_55 = _make_circuit(state_code="CA", full_charge_lbs=55.0, refrigerant="R-404A")
    res = evaluate_addition(ca_55, date(2026, 8, 14), 8.0, None, [4.0], 12.0)
    assert res["leak_rate_pct"] == 21.82
    assert res["federal_exceeded"] is True
    assert res["federal_repair_due"] == "2026-09-13"
    assert res["state_repair_due"] == "2026-08-28"
    assert res["binding_repair_due"] == "2026-08-28"
    assert res["inspection_cadence"] == "ANNUAL"


def test_ny_part_494_uses_20yr_gwp_ge_10():
    """NY DEC Part 494 (>= 50 lbs) uses 20-yr GWP >= 10, catching substances exempt under 100-yr GWP."""
    ny_ckt = _make_circuit(
        state_code="NY",
        full_charge_lbs=50.0,
        refrigerant="R-1233zd(E)",  # gwp_100=1 (fed exempt), gwp_20=14 (NY active!)
        category="COMFORT_COOLING",
    )
    res = evaluate_addition(ny_ckt, date(2026, 7, 1), 6.0, None, [], 6.0)
    assert res["federal_covered"] is False
    assert res["state_active"] is True
    assert "NY_DEC_PART_494" in res["jurisdictions_applied"]
    assert res["retention_until"] == "2031-07-01"


def test_wa_wac_173_443_zero_pct_repair_and_ecology_notification_thresholds():
    """WA triggers 14-day repair at >0% and Ecology notification at 16% Comm / 24% IPR / 8% Comfort."""
    wa_comm = _make_circuit(state_code="WA", full_charge_lbs=100.0, category="COMMERCIAL_REFRIGERATION")
    # 10% -> below 16% notify, below 20% fed, but WA 0% repair fires (14d)
    res_low = evaluate_addition(wa_comm, date(2026, 5, 1), 10.0, None, [], 10.0)
    assert res_low["state_repair_triggered"] is True
    assert res_low["binding_repair_due"] == "2026-05-15"
    assert res_low["wa_state_notification_triggered"] is False

    # 16% -> triggers WA Ecology notification!
    res_notify = evaluate_addition(wa_comm, date(2026, 5, 1), 16.0, None, [], 16.0)
    assert res_notify["wa_state_notification_triggered"] is True

    # Comfort cooling 8% -> triggers WA Ecology notification!
    wa_comfort = _make_circuit(state_code="WA", full_charge_lbs=50.0, category="COMFORT_COOLING")
    res_comfort = evaluate_addition(wa_comfort, date(2026, 5, 1), 4.0, None, [], 4.0)
    assert res_comfort["leak_rate_pct"] == 8.0
    assert res_comfort["wa_state_notification_triggered"] is True


# --- 3. Annualizing vs Rolling Average & 89 FR 82724 Transition Rule ---


def test_30_day_topoff_annualizing_vs_rolling_average_divergence():
    """2-lb top-off 30 days after prior 2-lb add on 50-lb cooler: 48.67% Annualizing vs 8.0% Rolling Average."""
    ann = _make_circuit(full_charge_lbs=50.0, method="ANNUALIZING")
    roll = _make_circuit(full_charge_lbs=50.0, method="ROLLING_AVERAGE")

    res_ann = evaluate_addition(
        ann,
        service_date=date(2026, 5, 31),
        lbs_added=2.0,
        prior_add_date=date(2026, 5, 1),
        prior_window_lbs_list=[2.0],
        cy_total_lbs_incl_this=4.0,
    )
    res_roll = evaluate_addition(
        roll,
        service_date=date(2026, 5, 31),
        lbs_added=2.0,
        prior_add_date=date(2026, 5, 1),
        prior_window_lbs_list=[2.0],
        cy_total_lbs_incl_this=4.0,
    )

    assert res_ann["leak_rate_pct"] == 48.67
    assert res_ann["federal_exceeded"] is True
    assert res_ann["binding_repair_due"] == "2026-06-30"

    assert res_roll["leak_rate_pct"] == 8.0
    assert res_roll["federal_exceeded"] is False
    assert res_roll["binding_repair_due"] is None


def test_2026_transition_rule_89_fr_82724():
    """Use 365 days on first 2026 event ONLY if prior_add_date is None and not has_prior_pre2026_records."""
    ann = _make_circuit(full_charge_lbs=55.0, method="ANNUALIZING")

    # No prior pre-2026 records -> 365 days applied -> 8 / 55 * 100 = 14.55% (compliant)
    res_no_prior = evaluate_addition(
        ann,
        service_date=date(2026, 2, 1),
        lbs_added=8.0,
        prior_add_date=None,
        prior_window_lbs_list=[],
        cy_total_lbs_incl_this=8.0,
        has_prior_pre2026_records=False,
    )
    assert res_no_prior["transition_rule_applied"] is True
    assert res_no_prior["effective_days"] == 365
    assert res_no_prior["leak_rate_pct"] == 14.55
    assert res_no_prior["federal_exceeded"] is False

    # Facility holds 2025 service records (2025-12-01, 62 days prior) -> must use 62 days!
    res_with_2025 = evaluate_addition(
        ann,
        service_date=date(2026, 2, 1),
        lbs_added=8.0,
        prior_add_date=date(2025, 12, 1),
        prior_window_lbs_list=[],
        cy_total_lbs_incl_this=8.0,
        has_prior_pre2026_records=True,
    )
    assert res_with_2025["transition_rule_applied"] is False
    assert res_with_2025["effective_days"] == 62
    assert res_with_2025["leak_rate_pct"] == 85.63
    assert res_with_2025["federal_exceeded"] is True


def test_rolling_average_window_reset_requires_10_day_followup():
    """Rolling Average window resets ONLY if passed follow-up verification test was within 10 days of initial test."""
    # Passed follow-up within 7 days -> resets window!
    start_ok, reset_ok = compute_rolling_window_start(
        service_date=date(2026, 9, 1),
        last_passed_followup_date=date(2026, 6, 10),
        paired_initial_verification_date=date(2026, 6, 3),
    )
    assert reset_ok is True
    assert start_ok == date(2026, 6, 10)

    # Passed follow-up 15 days after initial test (> 10 days) -> DOES NOT reset window!
    start_late, reset_late = compute_rolling_window_start(
        service_date=date(2026, 9, 1),
        last_passed_followup_date=date(2026, 6, 18),
        paired_initial_verification_date=date(2026, 6, 3),
    )
    assert reset_late is False
    assert start_late == date(2025, 9, 1)


# --- 4. Seasonal Variance, 98% Purged Destruction & 125% Chronic Leaker ---


def test_seasonal_variance_requires_linked_removal_id():
    """SEASONAL_VARIANCE_ADDITION is excluded ONLY when linked_seasonal_removal_id is present."""
    ckt = _make_circuit(full_charge_lbs=50.0)
    res_linked = evaluate_addition(
        ckt,
        date(2026, 10, 1),
        15.0,
        None,
        [],
        15.0,
        event_type="SEASONAL_VARIANCE_ADDITION",
        linked_seasonal_removal_id="evt_spring_removal_01",
    )
    assert res_linked["calculation_skipped"] is True
    assert res_linked["seasonal_variance_excluded"] is True

    # Missing linked removal -> auditor classifies it as a 30% leak!
    res_unlinked = evaluate_addition(
        ckt,
        date(2026, 10, 1),
        15.0,
        None,
        [],
        15.0,
        event_type="SEASONAL_VARIANCE_ADDITION",
        linked_seasonal_removal_id=None,
    )
    assert res_unlinked["calculation_skipped"] is False
    assert res_unlinked["leak_rate_pct"] == 30.0
    assert res_unlinked["federal_exceeded"] is True


def test_purged_98pct_and_125pct_chronic_leaker_side_by_side():
    """Purged/destroyed >=98% reduces leak rate; CY raw & exclusion-adjusted totals stored side-by-side for § 84.106(j)."""
    ckt = _make_circuit(full_charge_lbs=100.0, method="ROLLING_AVERAGE")
    res = evaluate_addition(
        ckt,
        service_date=date(2026, 11, 15),
        lbs_added=30.0,
        prior_add_date=date(2026, 7, 1),
        prior_window_lbs_list=[100.0],
        cy_total_lbs_incl_this=130.0,  # raw CY = 130% (>= 125%)
        lbs_purged_destroyed_98pct=15.0,
        cy_purged_destroyed_lbs_incl_this=15.0,  # adjusted CY = 115% (< 125%)
    )
    # Leak rate uses net 15 lbs + 100 prior = 115%
    assert res["leak_rate_pct"] == 115.0
    assert res["cy_raw_cumulative_pct"] == 130.0
    assert res["cy_adjusted_cumulative_pct"] == 115.0
    assert res["chronic_125_flag"] is True
    assert res["chronic_125_adjusted_flag"] is False
    assert res["chronic_hawk_report_due"] == "2027-03-01"


# --- 5. ALD § 84.108 & AP Completeness Gate § 84.106(l)(2) ---


def test_ald_eligibility_rules():
    """ALD applies strictly to Comm/IPR >= 1,500 lbs installed >= 2017-01-01; pre-2017 & comfort cooling exempt."""
    assert is_ald_required(_make_circuit(category="COMMERCIAL_REFRIGERATION", full_charge_lbs=1500.0, install_date=date(2017, 1, 1))) is True
    assert is_ald_required(_make_circuit(category="COMMERCIAL_REFRIGERATION", full_charge_lbs=1500.0, install_date=date(2016, 12, 31))) is False
    assert is_ald_required(_make_circuit(category="COMFORT_COOLING", full_charge_lbs=2500.0, install_date=date(2024, 1, 1))) is False
    assert is_ald_required(_make_circuit(category="IPR", full_charge_lbs=1499.9, install_date=date(2024, 1, 1))) is False


def test_ap_completeness_gate_rejects_lump_sum_and_missing_fields():
    defects = validate_completeness(
        {
            "is_lump_sum_refrigerant_suspected": True,
            "service_date": None,
            "epa_608_cert_number": None,
            "line_events": [
                {
                    "event_type": "REFRIGERANT_ADDITION",
                    "raw_unit_identifier": "Rack A",
                    "lbs_added": None,
                    "refrigerant_ashrae_code": None,
                },
                {
                    "event_type": "FOLLOWUP_VERIFICATION_TEST",
                    "raw_unit_identifier": "Rack A",
                    "verification_test_method": None,
                    "verification_test_passed": None,
                },
            ],
        }
    )
    assert len(defects) == 6
    assert any("Lump-sum" in d for d in defects)
    assert any("service_date" in d for d in defects)
    assert any("EPA Section 608" in d for d in defects)
    assert any("lbs_added" in d for d in defects)
    assert any("ASHRAE" in d for d in defects)
    assert any("Verification test" in d for d in defects)
