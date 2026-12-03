#!/usr/bin/env python3
"""Audit confirmatory progress and release TOST only when all matched seeds exist."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.analyze_cross_stack_pilot import artifact, sha256
from experiments.common.analyze_cross_stack_scheduled import analyze_run
from experiments.common.check_pilot_run import audit_run


STACKS = ("spruceid", "edc", "procivis")
PORTS = {"spruceid": 39201, "edc": 39211, "procivis": 39221}
RULE = {
    "server_to_client_byte_threshold": 975.5,
    "maximum_interpacket_cluster_gap_ms": 200.0,
    "evaluation_match_tolerance_ms": 350.0,
    "trial_windows_available_to_localiser": False,
    "origin_endpoint_known_to_observer": True,
}


def tost(run_differences: list[float]) -> dict[str, Any]:
    from scipy.stats import t
    n = len(run_differences)
    mean = sum(run_differences) / n
    variance = sum((value - mean) ** 2 for value in run_differences) / (n - 1)
    standard_error = math.sqrt(variance / n)
    critical = float(t.ppf(0.95, n - 1))
    interval = [mean - critical * standard_error, mean + critical * standard_error]
    return {
        "runs": n,
        "estimate": mean,
        "standard_error_clustered_by_run": standard_error,
        "confidence_interval_90": interval,
        "equivalence_margin": [-0.10, 0.10],
        "equivalent": interval[0] > -0.10 and interval[1] < 0.10,
        "test": "two one-sided tests at alpha 0.05 using run-clustered Student-t interval",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    index = json.loads((args.plan_root / "index.json").read_text())
    completed: list[dict[str, Any]] = []
    by_stack: dict[str, list[dict[str, Any]]] = {stack: [] for stack in STACKS}
    for record in index["runs"]:
        ordinal = int(record["ordinal"])
        directory = args.result_root / f"run-{ordinal:03d}"
        required = [directory / stack / name for stack in STACKS for name in ("analysis.json", "capture.json", "admission-audit.json", "packets.txt")]
        if not all(path.is_file() for path in required):
            continue
        stack_rows = {}
        for stack in STACKS:
            plan_path = args.plan_root / record["plans"][stack]["manifest"]
            plan_audit = audit_run(manifest_path=plan_path)
            if not plan_audit["manifest_signature_valid"]:
                raise SystemExit(f"run {ordinal} {stack}: invalid plan signature")
            analysis_path = directory / stack / "analysis.json"
            analysis = json.loads(analysis_path.read_text())
            if analysis["run_id"] != record["run_id"] or analysis["signed_plan_manifest_sha256"] != sha256(plan_path):
                raise SystemExit(f"run {ordinal} {stack}: plan/analysis identity mismatch")
            admission = json.loads((directory / stack / "admission-audit.json").read_text())
            if not admission.get("ok") or not admission.get("admission_ready") or not admission.get("manifest_signature_valid"):
                raise SystemExit(f"run {ordinal} {stack}: admission audit failed")
            entry = {
                "id": f"confirmatory-{ordinal:03d}-{stack}",
                "implementation": stack,
                "origin_port": PORTS[stack],
                "analysis": str((directory / stack / "analysis.json").relative_to(args.result_root)),
                "capture": str((directory / stack / "capture.json").relative_to(args.result_root)),
                "transcript": str((directory / stack / "packets.txt").relative_to(args.result_root)),
            }
            row = analyze_run(args.result_root, entry, RULE)
            stack_rows[stack] = row
            by_stack[stack].append(row)
        completed.append({"ordinal": ordinal, "run_id": record["run_id"], "stacks": stack_rows})

    descriptive = {}
    for stack, rows in by_stack.items():
        status = sum(row["status_windows"] for row in rows)
        controls = sum(row["control_windows"] for row in rows)
        status_fetch = sum(row["status_windows_with_fetch"] for row in rows)
        control_fetch = sum(row["control_windows_with_fetch"] for row in rows)
        descriptive[stack] = {
            "completed_runs": len(rows),
            "status_windows": status,
            "status_windows_with_fetch": status_fetch,
            "control_windows": controls,
            "control_windows_with_fetch": control_fetch,
            "revoked_presentations": sum(row["revoked_presentations"] for row in rows),
            "revoked_correct": sum(row["revoked_correct"] for row in rows),
            "fetch_localisation_matched": sum(row["fetch_localisation"]["matched_events"] for row in rows),
            "fetch_localisation_predicted": sum(row["fetch_localisation"]["predicted_events"] for row in rows),
        }
    complete = len(completed) == 70 and all(len(rows) == 70 for rows in by_stack.values())
    equivalence = None
    if complete:
        equivalence = {
            stack: tost([
                row["status_windows_with_fetch"] / row["status_windows"]
                - row["control_windows_with_fetch"] / row["control_windows"]
                for row in rows
            ])
            for stack, rows in by_stack.items()
        }
    claim_boundary = (
        "Completed preregistered controlled-localhost confirmatory result. Equivalence applies only to "
        "status-versus-control issuer-fetch probability under the five-second scheduled experimental "
        "integrations and the frozen +/-0.10 margin; it is not a product-default, deployed-network, "
        "global-observer, or general VC-unlinkability claim."
        if complete
        else
        "Interim completeness and integrity report only. Descriptive counts are not an equivalence result; "
        "the predeclared TOST is mechanically withheld until all 70 matched seeds per stack pass admission."
    )
    report = {
        "schema": "vc-unlinkability.scheduled-confirmatory-progress/v1",
        "classification": "confirmatory-result" if complete else "incomplete-confirmatory-progress-not-a-result",
        "planned_matched_seeds": 70,
        "completed_matched_seeds": len(completed),
        "completed_stack_runs": sum(len(rows) for rows in by_stack.values()),
        "planned_stack_runs": 210,
        "completion_fraction": len(completed) / 70,
        "descriptive_progress": descriptive,
        "equivalence_test_status": "evaluated" if complete else "withheld-until-all-70-matched-seeds-pass-admission",
        "equivalence_test": equivalence,
        "completed_runs": completed,
        "inputs": {"plan_index": artifact(args.plan_root / "index.json"), "progress_ledger": artifact(args.result_root / "progress.jsonl")},
        "source_sha256": {"analyzer": sha256(Path(__file__)), "scheduled_run_analyzer": sha256(Path(__file__).with_name("analyze_cross_stack_scheduled.py")), "plan_auditor": sha256(Path(__file__).with_name("check_pilot_run.py"))},
        "claim_boundary": claim_boundary,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
