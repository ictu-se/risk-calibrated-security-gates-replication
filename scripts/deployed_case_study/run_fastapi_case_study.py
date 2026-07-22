#!/usr/bin/env python3
from __future__ import annotations

import csv
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from statistics import mean

import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results" / "deployed_case_study"
TABLES = ROOT / "tables"
FIGURES = ROOT / "figures"
SERVICE = "case_study.fastapi_gate_service:app"
HOST = "127.0.0.1"
PORT = 8765
BASE_URL = f"http://{HOST}:{PORT}"
THRESHOLDS = [3, 5, 8]


def stable_int(*parts: object, modulo: int = 10_000) -> int:
    import hashlib

    raw = "|".join(str(part) for part in parts).encode("utf-8")
    return int(hashlib.sha256(raw).hexdigest()[:12], 16) % modulo


def generate_cases() -> list[dict]:
    endpoints = [
        "/benefits/eligibility",
        "/health/records",
        "/land/transfer",
        "/open-data/export",
        "/registry/person",
        "/audit/events",
    ]
    cases = []
    for index in range(144):
        endpoint = endpoints[index % len(endpoints)]
        operation = ["create", "update", "export", "delete"][stable_int("op", index, modulo=4)]
        method = {"create": "POST", "update": "PUT", "export": "GET", "delete": "DELETE"}[operation]
        payload = {
            "subject_id": f"S{index:04d}",
            "operation": operation,
            "resource": {
                "/benefits/eligibility": "benefit_case",
                "/health/records": "medical_record",
                "/land/transfer": "parcel",
                "/open-data/export": "dataset",
                "/registry/person": "person_record",
                "/audit/events": "audit_event",
            }[endpoint],
            "amount": 100 + stable_int("amount", index, modulo=4000),
            "status": "approved" if stable_int("status", index, modulo=5) == 0 else "pending",
            "decision_basis": "rule-check" if stable_int("basis", index, modulo=4) else None,
            "parcel_id": f"P{index:04d}" if endpoint != "/land/transfer" or stable_int("parcel", index, modulo=5) else None,
            "include_pii": endpoint == "/open-data/export" and stable_int("pii", index, modulo=7) == 0,
            "query": "status:active",
        }
        scopes = ["read"]
        if stable_int("write", index, modulo=3):
            scopes.append("case:write")
        if stable_int("export", index, modulo=4) == 0:
            scopes.append("export:restricted")
        if stable_int("admin", index, modulo=9) == 0:
            scopes.append("admin")
        if stable_int("injection", index, modulo=17) == 0:
            payload["query"] = "' OR 1=1 --"
        if stable_int("negative", index, modulo=19) == 0:
            payload["amount"] = -stable_int("neg", index, modulo=500)

        dependency_version = ["2.4.0", "2.3.1", "2.0.2", "1.9.0", "1.8.1"][stable_int("dep", index, modulo=5)]
        schema_version = 1 if stable_int("schema", index, modulo=6) == 0 else 2
        build_signature = f"sig-{index:04d}" if stable_int("sig", index, modulo=8) else None
        trace_id = f"trace-{index:04d}" if stable_int("trace", index, modulo=10) else None

        fault_families = []
        risk_weight = 0.0
        if {"subject_id", "operation", "resource"} - set(payload) or (schema_version < 2 and endpoint in {"/benefits/eligibility", "/health/records"}):
            fault_families.append("schema")
            risk_weight += 4.0
        if payload["amount"] < 0 or (payload["status"] == "approved" and not payload["decision_basis"]) or (endpoint == "/land/transfer" and not payload["parcel_id"]):
            fault_families.append("semantic")
            risk_weight += 7.0
        if "' OR" in payload["query"] or payload["include_pii"] or dependency_version.startswith("1."):
            fault_families.append("security")
            risk_weight += 9.0
        if payload["resource"] in {"medical_record", "benefit_case"} and "case:write" not in scopes:
            fault_families.append("policy")
            risk_weight += 8.0
        if operation == "export" and "export:restricted" not in scopes:
            fault_families.append("policy")
            risk_weight += 8.0
        if operation == "delete" and "admin" not in scopes:
            fault_families.append("policy")
            risk_weight += 8.0
        if not build_signature or not trace_id:
            fault_families.append("provenance")
            risk_weight += 6.0
        if dependency_version in {"1.8.1", "1.9.0"}:
            fault_families.append("dependency")
            risk_weight += 5.0

        cases.append({
            "change_id": f"D{index+1:04d}",
            "endpoint": endpoint,
            "method": method,
            "payload": payload,
            "token_scopes": scopes,
            "schema_version": schema_version,
            "dependency_version": dependency_version,
            "build_signature": build_signature,
            "trace_id": trace_id,
            "faulty": bool(fault_families),
            "fault_families": sorted(set(fault_families)),
            "risk_weight": round(risk_weight, 2),
        })
    return cases


def request_json(path: str, payload: dict | None = None) -> tuple[dict, float, float]:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["content-type"] = "application/json"
    req = urllib.request.Request(BASE_URL + path, data=data, headers=headers)
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=5) as response:
        body = json.loads(response.read().decode("utf-8"))
        service_latency = float(response.headers.get("x-gate-service-latency-ms", "0"))
    client_latency = (time.perf_counter() - start) * 1000.0
    return body, client_latency, service_latency


def wait_for_server(proc: subprocess.Popen) -> None:
    for _ in range(80):
        if proc.poll() is not None:
            raise SystemExit("Uvicorn server exited before accepting requests.")
        try:
            request_json("/health")
            return
        except (urllib.error.URLError, TimeoutError):
            time.sleep(0.1)
    raise SystemExit("Timed out waiting for FastAPI service.")


def evaluate(cases: list[dict], evidence: list[dict]) -> list[dict]:
    total_risk = sum(case["risk_weight"] for case in cases)
    by_id = {case["change_id"]: case for case in cases}
    rows = []
    for threshold in THRESHOLDS:
        blocked = [row for row in evidence if row["risk_score"] >= threshold]
        blocked_ids = {row["change_id"] for row in blocked}
        faulty_ids = {case["change_id"] for case in cases if case["faulty"]}
        safe_ids = {case["change_id"] for case in cases if not case["faulty"]}
        blocked_risk = sum(by_id[cid]["risk_weight"] for cid in blocked_ids)
        tp = len(blocked_ids & faulty_ids)
        fp = len(blocked_ids & safe_ids)
        fn = len(faulty_ids - blocked_ids)
        rows.append({
            "threshold": threshold,
            "blocked_changes": len(blocked),
            "blocked_risk_pct": round(100.0 * blocked_risk / total_risk, 2),
            "escaped_risk_pct": round(100.0 * (total_risk - blocked_risk) / total_risk, 2),
            "change_recall_pct": round(100.0 * tp / (tp + fn), 2),
            "bad_block_rate_pct": round(100.0 * fp / len(safe_ids), 2) if safe_ids else 0.0,
            "mean_client_latency_ms": round(mean(row["client_latency_ms"] for row in blocked), 3) if blocked else 0.0,
            "mean_service_latency_ms": round(mean(row["service_latency_ms"] for row in blocked), 3) if blocked else 0.0,
            "mean_adjudication": round(mean(row["adjudication_burden"] for row in blocked), 3) if blocked else 0.0,
        })
    return rows


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def plot(rows: list[dict]) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    x = [str(row["threshold"]) for row in rows]
    fig, ax1 = plt.subplots(figsize=(8.4, 4.6))
    ax1.plot(x, [row["blocked_risk_pct"] for row in rows], marker="o", linewidth=2.2, label="Blocked risk")
    ax1.plot(x, [row["change_recall_pct"] for row in rows], marker="s", linewidth=2.2, label="Change recall")
    ax1.plot(x, [row["bad_block_rate_pct"] for row in rows], marker="^", linewidth=2.0, label="Bad-block rate")
    ax1.set_xlabel("Gate threshold")
    ax1.set_ylabel("Percent")
    ax1.set_ylim(-2, 105)
    ax1.grid(alpha=0.25)
    ax2 = ax1.twinx()
    ax2.bar(x, [row["mean_client_latency_ms"] for row in rows], alpha=0.20, color="#4c78a8", label="Client latency")
    ax2.set_ylabel("Mean client latency (ms)")
    handles1, labels1 = ax1.get_legend_handles_labels()
    handles2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(handles1 + handles2, labels1 + labels2, frameon=False, loc="lower left")
    fig.tight_layout()
    fig.savefig(FIGURES / "deployed_case_study_frontier.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / "deployed_case_study_frontier.png", dpi=320, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    cases = generate_cases()
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", SERVICE, "--host", HOST, "--port", str(PORT), "--log-level", "warning"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_server(proc)
        evidence = []
        for case in cases:
            payload = {key: case[key] for key in [
                "change_id",
                "endpoint",
                "method",
                "payload",
                "token_scopes",
                "schema_version",
                "dependency_version",
                "build_signature",
                "trace_id",
            ]}
            body, client_latency, service_latency = request_json("/gate/evidence", payload)
            evidence.append({
                "change_id": case["change_id"],
                "endpoint": case["endpoint"],
                "faulty": case["faulty"],
                "fault_families": ";".join(case["fault_families"]),
                "risk_weight": case["risk_weight"],
                "risk_score": body["risk_score"],
                "adjudication_burden": body["adjudication_burden"],
                "localized": body["localized"],
                "client_latency_ms": round(client_latency, 3),
                "service_latency_ms": round(service_latency, 3),
            })
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    rows = evaluate(cases, evidence)
    summary = {
        "cases": len(cases),
        "endpoints": len({case["endpoint"] for case in cases}),
        "faulty_cases": sum(1 for case in cases if case["faulty"]),
        "safe_cases": sum(1 for case in cases if not case["faulty"]),
        "total_risk_weight": round(sum(case["risk_weight"] for case in cases), 2),
        "mean_client_latency_ms": round(mean(row["client_latency_ms"] for row in evidence), 3),
        "mean_service_latency_ms": round(mean(row["service_latency_ms"] for row in evidence), 3),
        "thresholds": rows,
    }
    write_rows(RESULTS / "deployed_cases.csv", cases)
    write_rows(RESULTS / "deployed_evidence.csv", evidence)
    write_rows(TABLES / "deployed_case_study.csv", rows)
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    plot(rows)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
