# Independent EPA & State Regulatory Validation Protocol (`cfr84-gate` v2.1)

> **Status: ENGINEERING VERIFICATION COMPLETE — EXTERNAL COUNSEL / PE SIGN-OFF REQUIRED BEFORE PRODUCTION RELIANCE**
>
> Automated unit and boundary tests verify that `cfr84_gate/math_engine.py` faithfully implements the encoded formulas below, but **software tests cannot substitute for independent legal and environmental-engineering review**. Before relying on `cfr84-gate` for statutory EPA CDX/HAWK filings or state RMP/DEC/Ecology reporting, a qualified Clean Air Act / AIM Act environmental attorney and/or licensed refrigeration PE must review and sign off on every statutory vector below.

## 1. Governing Authorities Encoded

| Jurisdiction | Citation | Charge Threshold | GWP Metric & Cutoff | Leak Trigger | Repair Window | Retention |
|---|---|---|---|---|---|---|
| Federal EPA | 40 CFR Part 84 Subpart C (§ 84.106, § 84.108) | `>= 15.0 lbs` | Regulated HFC or `100-yr GWP > 53` (solely ODS exempt -> 40 CFR § 82.157) | IPR `30%`, Commercial `20%`, Comfort Cooling `10%` | `30 days` (`120 days` IPR shutdown) | `3 years` |
| California | 17 CCR § 95380 et seq. (CARB RMP) | `> 50.0 lbs` (strict `>`) | `100-yr GWP >= 150` | `0%` (any detected leak) | `14 days` | `5 years` |
| New York | 6 NYCRR Part 494 | `>= 50.0 lbs` | **`20-yr GWP >= 10`** (`gwp_20`) | Federal trigger + NY Part 494 leak repair | `14 days` | `5 years` |
| Washington | WAC 173-443 | `>= 50.0 lbs` | `100-yr GWP >= 150` | `0%` repair; Ecology notice at `24%` IPR / `16%` Commercial / `8%` Comfort | `14 days` | `5 years` |

## 2. Golden Boundary Vectors (Verified in `tests/test_p0_p1_p2_controls.py`)

| Vector ID | Rule Under Test | Input Boundary | Expected Result |
|---|---|---|---|
| `GV-01` | Federal 15 lb threshold | `14.99 lbs` vs `15.00 lbs` R-448A | `14.99` -> exempt; `15.00` -> covered |
| `GV-02` | Federal GWP > 53 & ODS exemption | R-22 (`is_ods_only=True`) vs R-454B (`gwp_100=466`) | R-22 -> exempt from Part 84; R-454B -> covered |
| `GV-03` | CA CARB strict `> 50.0 lbs` | `50.00 lbs` vs `50.01 lbs` R-404A in CA | `50.00` -> CA not triggered (`30d` fed); `50.01` -> CA triggered (`14d`, `0%`, `5yr`) |
| `GV-04` | NY DEC Part 494 `20-yr GWP >= 10` | `gwp_20=9.9` vs `gwp_20=10.0` at `50.0 lbs` in NY | `9.9` -> NY exempt; `10.0` -> NY covered (`14d`, `5yr`) |
| `GV-05` | WA Ecology notification threshold | `15.99%` vs `16.00%` Commercial `>= 50 lbs` in WA | `15.99%` -> repair only; `16.00%` -> `wa_ecology_notice_required=True` |
| `GV-06` | 89 FR 82724 2026 transition rule | First 2026 add with `has_prior_pre2026_records=False` vs `True` | `False` -> 365-day denominator; `True` -> actual elapsed days |
| `GV-07` | Rolling Average 10-day follow-up reset | Passed follow-up at day `10` vs day `11` after initial test | Day `10` -> window resets; Day `11` -> window does NOT reset |
| `GV-08` | § 84.106(j) 125% chronic leaker | `124.99%` vs `125.00%` calendar-year additions | `124.99%` -> False; `125.00%` -> `chronic_125_flag=True` (March 1 HAWK) |
| `GV-09` | § 84.106(j) 98% purged/destroyed exclusion | `130%` raw, `15%` purged/destroyed -> `115%` adjusted | Stored side-by-side; adjusted rate evaluated against 125% threshold |
| `GV-10` | § 84.108 ALD applicability | `1,500 lbs` Commercial installed `2016-12-31` vs `2017-01-01` | `2016-12-31` -> `NOT_REQUIRED`; `2017-01-01` -> `REQUIRED` |

## 3. Sign-Off Record

| Reviewer Role | Name / Firm / License | Scope Reviewed | Date | Signature / Approval |
|---|---|---|---|---|
| Environmental Counsel (40 CFR Part 84 / AIM Act) | _Pending external review_ | Federal Subpart C, 89 FR 82724, HAWK reporting | YYYY-MM-DD | _Pending_ |
| State Regulatory Specialist (CA / NY / WA) | _Pending external review_ | CARB RMP, NY Part 494, WA WAC 173-443 | YYYY-MM-DD | _Pending_ |
| Licensed Mechanical / Refrigeration PE | _Pending external review_ | Full-charge methods, seasonal variance, ALD calibration | YYYY-MM-DD | _Pending_ |
