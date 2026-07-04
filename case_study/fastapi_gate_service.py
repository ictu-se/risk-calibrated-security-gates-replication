from __future__ import annotations

import time
from typing import Any, Optional

from fastapi import FastAPI, Request
from pydantic import BaseModel, Field


app = FastAPI(title="Risk-calibrated gate mini case study")


class ChangeRequest(BaseModel):
    change_id: str
    endpoint: str
    method: str
    payload: dict[str, Any] = Field(default_factory=dict)
    token_scopes: list[str] = Field(default_factory=list)
    schema_version: int = 1
    dependency_version: str = "2.4.0"
    build_signature: Optional[str] = None
    trace_id: Optional[str] = None


@app.middleware("http")
async def timing_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    response.headers["x-gate-service-latency-ms"] = f"{elapsed_ms:.3f}"
    response.headers["x-gate-evidence-schema"] = "risk-gate-mini-v1"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


def has_scope(change: ChangeRequest, scope: str) -> bool:
    return scope in set(change.token_scopes)


def stage_record(stage: str, score: float, localized: bool, reason: str) -> dict[str, Any]:
    return {
        "stage": stage,
        "score": round(score, 3),
        "localized": localized,
        "reason": reason,
    }


def assess_contract(change: ChangeRequest) -> dict[str, Any]:
    required = {"subject_id", "operation", "resource"}
    missing = sorted(required - set(change.payload))
    if missing:
        return stage_record("contract", 4.5, True, "missing required fields")
    if change.schema_version < 2 and change.endpoint in {"/benefits/eligibility", "/health/records"}:
        return stage_record("contract", 2.2, True, "stale schema version")
    return stage_record("contract", 0.2, False, "contract satisfied")


def assess_policy(change: ChangeRequest) -> dict[str, Any]:
    resource = str(change.payload.get("resource", ""))
    operation = str(change.payload.get("operation", ""))
    if resource in {"medical_record", "benefit_case"} and not has_scope(change, "case:write"):
        return stage_record("policy", 5.4, True, "missing case write scope")
    if operation == "export" and not has_scope(change, "export:restricted"):
        return stage_record("policy", 4.8, True, "restricted export not authorized")
    if change.method == "DELETE" and not has_scope(change, "admin"):
        return stage_record("policy", 4.2, True, "delete requires admin scope")
    return stage_record("policy", 0.3, False, "policy satisfied")


def assess_security(change: ChangeRequest) -> dict[str, Any]:
    query = str(change.payload.get("query", "")).lower()
    if "' or" in query or "drop table" in query:
        return stage_record("security", 5.8, True, "injection-like query")
    if change.payload.get("include_pii") and change.endpoint == "/open-data/export":
        return stage_record("security", 5.2, True, "open export includes personal data")
    if change.dependency_version.startswith("1."):
        return stage_record("security", 3.1, True, "vulnerable dependency lineage")
    return stage_record("security", 0.4, False, "security checks passed")


def assess_semantic(change: ChangeRequest) -> dict[str, Any]:
    amount = change.payload.get("amount")
    status = change.payload.get("status")
    if isinstance(amount, (int, float)) and amount < 0:
        return stage_record("semantic", 5.2, True, "negative amount")
    if status == "approved" and not change.payload.get("decision_basis"):
        return stage_record("semantic", 4.6, True, "approval lacks basis")
    if change.endpoint == "/land/transfer" and not change.payload.get("parcel_id"):
        return stage_record("semantic", 3.8, True, "land transfer lacks parcel")
    return stage_record("semantic", 0.4, False, "semantic checks passed")


def assess_provenance(change: ChangeRequest) -> dict[str, Any]:
    if not change.build_signature:
        return stage_record("provenance", 3.6, True, "missing build signature")
    if not change.trace_id:
        return stage_record("provenance", 2.4, True, "missing trace identifier")
    return stage_record("provenance", 0.2, False, "provenance attached")


def assess_dependency(change: ChangeRequest) -> dict[str, Any]:
    if change.dependency_version in {"1.8.1", "1.9.0"}:
        return stage_record("dependency", 4.6, True, "blocked dependency version")
    if change.dependency_version.startswith("2.0."):
        return stage_record("dependency", 1.5, True, "dependency nearing policy floor")
    return stage_record("dependency", 0.2, False, "dependency accepted")


@app.post("/gate/evidence")
def gate_evidence(change: ChangeRequest) -> dict[str, Any]:
    stages = [
        assess_contract(change),
        assess_semantic(change),
        assess_security(change),
        assess_policy(change),
        assess_provenance(change),
        assess_dependency(change),
    ]
    positive = [stage for stage in stages if stage["score"] >= 1.0]
    adjudication = 0.35 * len(positive)
    if len(positive) >= 3:
        adjudication += 0.6
        stages.append(stage_record("adjudication", 1.8, True, "multiple evidence families"))
    risk_score = round(sum(stage["score"] for stage in stages), 3)
    return {
        "change_id": change.change_id,
        "risk_score": risk_score,
        "adjudication_burden": round(adjudication, 3),
        "localized": any(stage["localized"] for stage in positive),
        "evidence": stages,
    }
