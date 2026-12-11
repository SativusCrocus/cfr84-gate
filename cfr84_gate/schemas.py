"""Strict Pydantic v2 schemas for VLM extraction, compliance ledger entries, and API payloads."""

from __future__ import annotations

from datetime import date
from typing import Literal, Optional

from pydantic import BaseModel, Field

LeakRateMethod = Literal["ANNUALIZING", "ROLLING_AVERAGE"]
ApplianceCategory = Literal["IPR", "COMMERCIAL_REFRIGERATION", "COMFORT_COOLING", "OTHER"]
FullChargeMethod = Literal["NAMEPLATE", "ENGINEERING_CALC", "WEIGHED", "MIDPOINT"]
EventType = Literal[
    "REFRIGERANT_ADDITION",
    "REFRIGERANT_RECOVERY",
    "LEAK_REPAIR",
    "INITIAL_VERIFICATION_TEST",
    "FOLLOWUP_VERIFICATION_TEST",
    "PERIODIC_LEAK_INSPECTION",
    "ALD_CALIBRATION",
    "SEASONAL_VARIANCE_REMOVAL",
    "SEASONAL_VARIANCE_ADDITION",
    "MOTHBALL_EVACUATION",
    "RETROFIT_OR_INSTALL",
]
ClockType = Literal[
    "REPAIR_14D",
    "REPAIR_30D",
    "REPAIR_120D",
    "FOLLOWUP_VERIFICATION_10D",
    "QUARTERLY_INSPECTION",
    "ANNUAL_INSPECTION",
    "ALD_CALIBRATION",
]
ClockStatus = Literal[
    "OPEN",
    "CLOSED",
    "EXTENSION_FILED",
    "RETROFIT_PLAN",
    "SUSPENDED_MOTHBALL",
]


class ExtractedLineEvent(BaseModel):
    event_type: EventType
    raw_unit_identifier: str = Field(..., min_length=1)
    model_number: Optional[str] = None
    serial_number: Optional[str] = None
    refrigerant_ashrae_code: Optional[str] = None
    lbs_added: Optional[float] = Field(default=None, ge=0)
    lbs_recovered: Optional[float] = Field(default=None, ge=0)
    lbs_purged_destroyed_98pct: Optional[float] = Field(default=None, ge=0)
    linked_seasonal_removal_id: Optional[str] = None
    verification_test_method: Optional[str] = None
    verification_test_passed: Optional[bool] = None
    leak_location_notes: Optional[str] = None
    line_total_usd: Optional[float] = Field(default=None, ge=0)
    unit_price_usd: Optional[float] = Field(default=None, ge=0)


class ExtractedInvoiceEvent(BaseModel):
    """Strict JSON contract separating probabilistic VLM extraction from deterministic ledger math."""

    source_sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    vendor_name: str
    vendor_email: Optional[str] = None
    invoice_number: str
    invoice_date: Optional[date] = None
    service_date: Optional[date] = None
    job_site_address: Optional[str] = None
    technician_name: Optional[str] = None
    epa_608_cert_number: Optional[str] = None
    is_lump_sum_refrigerant_suspected: bool = False
    extraction_confidence: float = Field(..., ge=0.0, le=1.0)
    extraction_tier: Literal["FAST_PATH", "TIER1_GEMINI_2_5_FLASH", "TIER2_CLAUDE_SONNET_4_6"] = (
        "TIER1_GEMINI_2_5_FLASH"
    )
    line_events: list[ExtractedLineEvent] = Field(default_factory=list)


class BaselineSnapshot(BaseModel):
    appliance_category: ApplianceCategory
    full_charge_lbs: float
    full_charge_method: FullChargeMethod
    refrigerant: str
    gwp_100yr: float
    gwp_20yr: float
    ald_required: bool


class CalculationSnapshot(BaseModel):
    method_locked: LeakRateMethod
    lookback_window_start: Optional[str] = None
    window_reset_by_followup_test_id: Optional[str] = None
    lbs_added_event: float
    lbs_purged_destroyed_98pct: float = 0.0
    lbs_added_window_total: float
    calculated_leak_rate_pct: float
    federal_threshold_pct: float
    federal_exceeded: bool
    state_active: bool
    state_repair_triggered: bool
    wa_state_notification_triggered: bool = False
    calendar_year_raw_cumulative_pct: float
    calendar_year_adjusted_cumulative_pct: float
    chronic_125_flag: bool
    chronic_125_adjusted_flag: bool


class ClocksOpenedSnapshot(BaseModel):
    federal_repair_due: Optional[str] = None
    state_repair_due: Optional[str] = None
    binding_repair_due: Optional[str] = None
    followup_verification_window_days: int = 10
    post_repair_inspection_cadence: Literal["NONE", "ANNUAL", "QUARTERLY"] = "NONE"
    chronic_hawk_report_due: Optional[str] = None
    retention_until: str


class ComplianceLedgerEntry(BaseModel):
    """Deterministic, audit-immutable ledger entry."""

    ledger_entry_id: str
    facility_id: str
    circuit_id: str
    source_sha256: str
    service_date: date
    jurisdictions_applied: list[str]
    baseline_snapshot: BaselineSnapshot
    calculation: CalculationSnapshot
    clocks_opened: ClocksOpenedSnapshot


class ClockCompletionRequest(BaseModel):
    service_date: date
    technician_name: str = Field(..., min_length=1)
    epa_608_cert_number: str = Field(..., min_length=1)
    verification_test_method: Optional[str] = None
    verification_test_passed: Optional[bool] = None
    leak_location_notes: Optional[str] = None
    notes: Optional[str] = None


class BaselineConfirmationRequest(BaseModel):
    circuit_id: Optional[str] = None
    unit_identifier: str = Field(..., min_length=1)
    state_code: str = Field(..., min_length=2, max_length=2)
    category: ApplianceCategory
    full_charge_lbs: float = Field(..., gt=0)
    full_charge_method: FullChargeMethod
    refrigerant: str = Field(..., min_length=2)
    method_locked: LeakRateMethod = "ROLLING_AVERAGE"
    install_date: Optional[date] = None
    needs_ipr_shutdown: bool = False


class BackfillCircuitInput(BaseModel):
    circuit_id: str
    unit_identifier: str
    state_code: str = "TX"
    category: ApplianceCategory = "COMMERCIAL_REFRIGERATION"
    full_charge_lbs: float = Field(..., gt=0)
    refrigerant: str = "R-404A"
    method_locked: LeakRateMethod = "ROLLING_AVERAGE"
    install_date: Optional[date] = None
    needs_ipr_shutdown: bool = False


class BackfillScanRequest(BaseModel):
    facility_id: str = "backfill-preview"
    has_prior_pre2026_records: bool = False
    circuits: list[BackfillCircuitInput]
    invoices: list[ExtractedInvoiceEvent]
