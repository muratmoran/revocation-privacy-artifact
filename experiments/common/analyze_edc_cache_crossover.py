#!/usr/bin/env python3
"""Analyze the prospectively signed paired EDC cache crossover."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import random
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def quantile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = probability * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def verify_plan(project_root: Path, plan_root: Path) -> tuple[dict[str, Any], Path]:
    path = plan_root / "study-plan.json"
    plan = json.loads(path.read_text())
    if plan.get("classification") != "prospectively-frozen-same-stack-cache-crossover-plan":
        raise SystemExit("unexpected cache-crossover plan classification")
    public = serialization.load_pem_public_key((plan_root / plan["integrity"]["public_key_path"]).read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise SystemExit("cache-crossover plan key is not Ed25519")
    public.verify((plan_root / plan["integrity"]["signature_path"]).read_bytes(), path.read_bytes())
    for descriptor in plan["source_sha256"].values():
        if sha256(project_root / descriptor["path"]) != descriptor["sha256"]:
            raise SystemExit(f"source changed after plan freeze: {descriptor['path']}")
    return plan, path


def load_cell(path: Path, origin_path: Path, seed: str, validity: int, plan: dict[str, Any]) -> dict[str, Any]:
    report = json.loads(path.read_text())
    if report.get("result") != "completed-calibration":
        raise SystemExit(f"incomplete crossover cell: {path}")
    if report["schedule"]["seed"] != seed or report["cache"]["configured_validity_ms"] != validity:
        raise SystemExit(f"crossover identity mismatch: {path}")
    if report["origin"]["observer_view_sha256"] != sha256(origin_path):
        raise SystemExit(f"crossover origin hash mismatch: {origin_path}")
    expected_counts = plan["design"]["conditions_per_arm"]
    if report["schedule"]["conditions"] != expected_counts:
        raise SystemExit(f"crossover condition allocation mismatch: {path}")
    for plan_name, raw_name in (
        ("native_shell", "pilot_shell"),
        ("native_trial_runner", "pilot_runner"),
        ("admission_adapter", "admission_adapter"),
        ("controlled_origin", "controlled_origin"),
    ):
        if report["source_sha256"][raw_name] != plan["source_sha256"][plan_name]["sha256"]:
            raise SystemExit(f"crossover raw source mismatch: {path} {plan_name}")
    status = [row for row in report["trials"] if row["condition"] == "presentation_status"]
    controls = [row for row in report["trials"] if row["condition"] != "presentation_status"]
    status_fetch = sum(row["origin_gets"] > 0 for row in status)
    control_fetch = sum(row["origin_gets"] > 0 for row in controls)
    return {
        "run_id": report["run_id"],
        "q": status_fetch / len(status),
        "b": control_fetch / len(controls),
        "status_windows": len(status),
        "status_windows_with_fetch": status_fetch,
        "control_windows": len(controls),
        "control_windows_with_fetch": control_fetch,
        "status_origin_gets": sum(row["origin_gets"] for row in status),
        "analysis": {"path": str(path), "sha256": sha256(path), "bytes": path.stat().st_size},
        "origin": {"path": str(origin_path), "sha256": sha256(origin_path), "bytes": origin_path.stat().st_size},
    }


def mean(values: list[float]) -> float:
    return sum(values) / len(values)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    project_root = args.project_root.resolve()
    plan, plan_path = verify_plan(project_root, args.plan_root)
    pair_rows = []
    raw_inputs = []
    for pair in plan["pairs"]:
        cells = {}
        for arm in pair["arms"]:
            path = args.result_root / arm["result_path"]
            origin = args.result_root / arm["origin_path"]
            cell = load_cell(path, origin, pair["schedule_seed"], arm["cache_validity_ms"], plan)
            cells[arm["cache_validity_ms"]] = cell
            raw_inputs.extend((cell["analysis"], cell["origin"]))
        pair_rows.append({
            "ordinal": pair["ordinal"],
            "pair_id": pair["pair_id"],
            "schedule_seed": pair["schedule_seed"],
            "q_1ms": cells[1]["q"],
            "q_3000ms": cells[3000]["q"],
            "paired_q_difference": cells[1]["q"] - cells[3000]["q"],
            "b_1ms": cells[1]["b"],
            "b_3000ms": cells[3000]["b"],
            "gets_per_status_1ms": cells[1]["status_origin_gets"] / cells[1]["status_windows"],
            "gets_per_status_3000ms": cells[3000]["status_origin_gets"] / cells[3000]["status_windows"],
            "cells": {str(key): value for key, value in sorted(cells.items())},
        })
    pair_count = len(pair_rows)
    expected_pairs = plan["design"]["independent_schedule_pairs"]
    if pair_count != expected_pairs:
        raise SystemExit("crossover pair count mismatch")
    replicates = int(plan["primary_endpoint"]["bootstrap_replicates"])
    seed_material = json.dumps(
        [[row["q_1ms"], row["q_3000ms"]] for row in pair_rows], separators=(",", ":")
    ).encode()
    rng = random.Random(int.from_bytes(hashlib.sha256(seed_material).digest()[:16], "big"))
    bootstrap = []
    for _ in range(replicates):
        bootstrap.append(mean([
            pair_rows[rng.randrange(pair_count)]["paired_q_difference"]
            for _ in range(pair_count)
        ]))
    q_difference = mean([row["paired_q_difference"] for row in pair_rows])
    interval = [quantile(bootstrap, 0.025), quantile(bootstrap, 0.975)]
    margin = float(plan["primary_endpoint"]["minimum_mean_reduction"])
    arms = {}
    for validity in (1, 3000):
        key = str(validity)
        q_values = [row[f"q_{validity}ms"] for row in pair_rows]
        b_values = [row[f"b_{validity}ms"] for row in pair_rows]
        total_status = sum(row["cells"][key]["status_windows"] for row in pair_rows)
        total_status_fetch = sum(row["cells"][key]["status_windows_with_fetch"] for row in pair_rows)
        total_control = sum(row["cells"][key]["control_windows"] for row in pair_rows)
        total_control_fetch = sum(row["cells"][key]["control_windows_with_fetch"] for row in pair_rows)
        q = total_status_fetch / total_status
        b = total_control_fetch / total_control
        arms[key] = {
            "cache_validity_ms": validity,
            "independent_run_clusters": pair_count,
            "status_windows": total_status,
            "status_windows_with_fetch": total_status_fetch,
            "control_windows": total_control,
            "control_windows_with_fetch": total_control_fetch,
            "q": q,
            "b": b,
            "mean_run_q": mean(q_values),
            "mean_run_b": mean(b_values),
            "fetch_likelihood_ratio_q_over_b": (
                {"estimate": "positive-infinity", "reason": "q>0 and b=0"}
                if q > 0 and b == 0 else {"estimate": q / b if b else None}
            ),
            "posterior_after_fetch_at_experimental_prior": (
                {"prior": 1 / 3, "estimate": 1.0, "absolute_advantage": 2 / 3}
                if q > 0 and b == 0 else None
            ),
            "mean_origin_gets_per_status_presentation": mean([
                row[f"gets_per_status_{validity}ms"] for row in pair_rows
            ]),
        }
    primary_pass = interval[0] > margin
    report = {
        "schema": "vc-unlinkability.edc-cache-crossover-result/v1",
        "classification": "completed-prospective-same-stack-cache-crossover-result",
        "primary_result": {
            "estimand": plan["primary_endpoint"]["estimand"],
            "paired_mean_q_1ms_minus_q_3000ms": q_difference,
            "paired_cluster_bootstrap_95": interval,
            "minimum_mean_reduction": margin,
            "decision": "pass" if primary_pass else "fail",
            "decision_rule": plan["primary_endpoint"]["decision"],
            "bootstrap_replicates": replicates,
        },
        "arms": arms,
        "secondary_results": {
            "pairs_with_q_1ms_greater_than_q_3000ms": sum(
                row["q_1ms"] > row["q_3000ms"] for row in pair_rows
            ),
            "pairs": pair_count,
            "paired_mean_gets_per_status_difference_1ms_minus_3000ms": mean([
                row["gets_per_status_1ms"] - row["gets_per_status_3000ms"]
                for row in pair_rows
            ]),
            "zero_background_boundary": all(
                row["b_1ms"] == 0 and row["b_3000ms"] == 0 for row in pair_rows
            ),
            "freshness": "not measured; no lifecycle transition occurs in this crossover",
        },
        "interpretation": (
            "This same-stack prospective crossover identifies the effect of the configured cache-validity change "
            "on exposure frequency and request multiplicity. If both b estimates are zero, reducing q does not make "
            "a residual observed fetch less presentation-specific at the empirical point."
        ),
        "pair_level_results": pair_rows,
        "inputs": {
            "study_plan": {"path": str(plan_path), "sha256": sha256(plan_path)},
            "raw_artifacts": sorted(raw_inputs, key=lambda row: row["path"]),
        },
        "source_sha256": {"analyzer": sha256(Path(__file__))},
        "claim_boundary": plan["claim_boundary"],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "decision": report["primary_result"]["decision"],
        "paired_mean_difference": q_difference,
        "bootstrap_95": interval,
        "output": str(args.output),
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
