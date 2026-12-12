"""Bounded structured imports, isolated by facility; no public PDF provider calls."""
import csv
import hashlib
import io
import json
from fastapi import HTTPException, Request
from starlette.datastructures import UploadFile
from cfr84_gate.schemas import BackfillScanRequest, BackfillCircuitInput, ExtractedInvoiceEvent


async def parse_uploads(request: Request, raw: bytes) -> list[BackfillScanRequest]:
    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}
    bounded = Request(request.scope, receive)
    groups = {}
    def add(facility, circuits, invoices, prior=False):
        group = groups.setdefault(facility, {"facility_id": facility, "circuits": {}, "invoices": [], "has_prior_pre2026_records": prior})
        if group["has_prior_pre2026_records"] != prior:
            raise ValueError("Conflicting history settings")
        for circuit in circuits:
            key = circuit.circuit_id.lower()
            existing = group["circuits"].get(key)
            if existing is not None and existing != circuit:
                raise ValueError("Conflicting equipment baseline")
            group["circuits"][key] = circuit
        group["invoices"].extend(invoices)
    try:
        async with bounded.form(max_files=10, max_fields=0) as form:
            if not form.getlist("files"):
                raise ValueError("No files")
            for upload in form.getlist("files"):
                if not isinstance(upload, UploadFile):
                    raise ValueError("Invalid file")
                content = await upload.read()
                name = (upload.filename or "").lower()
                if name.endswith(".json"):
                    req = BackfillScanRequest.model_validate(json.loads(content.decode("utf-8-sig")))
                    add(req.facility_id, req.circuits, req.invoices, req.has_prior_pre2026_records)
                elif name.endswith(".csv"):
                    for row in csv.DictReader(io.StringIO(content.decode("utf-8-sig"))):
                        def required(key):
                            value = (row.get(key) or "").strip()
                            if not value:
                                raise ValueError(f"Missing {key}")
                            return value
                        fac = required("facility_id")
                        circuit = BackfillCircuitInput(circuit_id=required("circuit_id"), unit_identifier=required("unit_identifier"), state_code=required("state_code"), category=required("category"), full_charge_lbs=float(required("full_charge_lbs")), refrigerant=required("refrigerant"), method_locked=required("method_locked"))
                        lump = (row.get("is_lump_sum_refrigerant_suspected") or "false").lower() in ("true", "1", "yes")
                        weight = (row.get("lbs_added") or "").strip()
                        inv = ExtractedInvoiceEvent(source_sha256=hashlib.sha256(content).hexdigest(), extraction_confidence=1, extraction_tier="FAST_PATH", vendor_name=required("vendor_name"), invoice_number=required("invoice_number"), service_date=row.get("service_date") or None, technician_name=row.get("technician_name") or None, epa_608_cert_number=row.get("epa_608_cert_number") or None, is_lump_sum_refrigerant_suspected=lump, line_events=[{"event_type": row.get("event_type") or "REFRIGERANT_ADDITION", "raw_unit_identifier": circuit.circuit_id, "refrigerant_ashrae_code": circuit.refrigerant if weight else None, "lbs_added": float(weight) if weight else None}])
                        add(fac, [circuit], [inv])
                else:
                    raise ValueError("Only CSV and structured JSON are accepted")
                if sum(len(g["circuits"]) for g in groups.values()) > 200 or sum(len(g["invoices"]) for g in groups.values()) > 500:
                    raise HTTPException(413, "Maximum 200 circuits and 500 invoices per request")
        if not groups:
            raise ValueError("No records")
        result = []
        for group in groups.values():
            group["circuits"] = list(group["circuits"].values())
            aliases = {}
            for circuit in group["circuits"]:
                for alias in (circuit.circuit_id.lower(), circuit.unit_identifier.lower()):
                    if alias in aliases and aliases[alias] != circuit.circuit_id:
                        raise ValueError("Ambiguous circuit identifiers")
                    aliases[alias] = circuit.circuit_id
            result.append(BackfillScanRequest.model_validate(group))
        return result
    except (ValueError, TypeError, KeyError, UnicodeError, csv.Error) as exc:
        raise HTTPException(422, "Invalid structured upload. Check required fields, equipment baselines and file format.") from exc
