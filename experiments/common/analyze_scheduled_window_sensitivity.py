#!/usr/bin/env python3
"""Post-result trial-window sensitivity for scheduled issuer-fetch exposure."""

from __future__ import annotations

import argparse
import datetime
import json
import math
from pathlib import Path
import statistics
import sys
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.analyze_cross_stack_pilot import artifact, sha256


STACKS = ("spruceid", "edc", "procivis")
WIDTHS_SECONDS = (0.25, 0.5, 1.0, 1.5, 2.0)


def epoch(value: str) -> float:
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def window_start_epoch(window: dict[str, Any]) -> float:
    if "window_start_epoch" in window:
        return float(window["window_start_epoch"])
    return epoch(window["window_started_at"])


def window_end_epoch(window: dict[str, Any]) -> float:
    if "window_end_epoch" in window:
        return float(window["window_end_epoch"])
    return epoch(window["window_ended_at"])


def mean_t_interval(values: list[float]) -> dict[str, Any]:
    from scipy.stats import t

    if len(values) < 2:
        raise ValueError("at least two run-level values are required")
    mean = statistics.mean(values)
    standard_error = statistics.stdev(values) / math.sqrt(len(values))
    critical = float(t.ppf(0.95, len(values) - 1))
    return {
        "runs": len(values),
        "estimate": mean,
        "standard_error_clustered_by_run": standard_error,
        "confidence_interval_90": [
            mean - critical * standard_error,
            mean + critical * standard_error,
        ],
    }


def observed_origin_events(directory: Path, capture: dict[str, Any]) -> list[float]:
    origin_path = directory / capture["origin_view"]["path"]
    if sha256(origin_path) != capture["origin_view"]["sha256"]:
        raise SystemExit(f"origin hash mismatch: {origin_path}")
    rows = [json.loads(line) for line in origin_path.read_text().splitlines() if line.strip()]
    return [
        epoch(row["observed_at"])
        for row in rows
        if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"
    ]


def analyze_run(
    *,
    ordinal: int,
    stack: str,
    interval: float,
    plan_path: Path,
    directory: Path,
) -> dict[str, Any]:
    required = [directory / name for name in ("analysis.json", "capture.json", "admission-audit.json")]
    if not all(path.is_file() for path in required):
        raise SystemExit(f"incomplete run: {directory}")
    analysis_path = directory / "analysis.json"
    capture_path = directory / "capture.json"
    analysis = json.loads(analysis_path.read_text())
    capture = json.loads(capture_path.read_text())
    admission = json.loads((directory / "admission-audit.json").read_text())
    if not admission.get("ok") or not admission.get("admission_ready") or not admission.get("manifest_signature_valid"):
        raise SystemExit(f"failed admission: {directory}")
    if analysis["signed_plan_manifest_sha256"] != sha256(plan_path):
        raise SystemExit(f"plan/result hash mismatch: {directory}")
    if capture["analysis"]["sha256"] != sha256(analysis_path):
        raise SystemExit(f"capture/analysis hash mismatch: {directory}")
    if float(analysis["scheduled_interval_seconds"]) != interval:
        raise SystemExit(f"interval mismatch: {directory}")
    events = observed_origin_events(directory, capture)
    result_by_width = {}
    for width in WIDTHS_SECONDS:
        exposed = {condition: 0 for condition in ("presentation_status", "presentation_no_status", "null")}
        totals = {condition: 0 for condition in exposed}
        for window in analysis["windows"]:
            condition = window["condition"]
            totals[condition] += 1
            start = window_start_epoch(window)
            end = window_end_epoch(window)
            midpoint = (start + end) / 2
            lower = midpoint - width / 2
            upper = midpoint + width / 2
            exposed[condition] += any(lower <= event <= upper for event in events)
        status = exposed["presentation_status"]
        controls = exposed["presentation_no_status"] + exposed["null"]
        status_total = totals["presentation_status"]
        control_total = totals["presentation_no_status"] + totals["null"]
        total_exposed = status + controls
        total_windows = status_total + control_total
        expected = min(1.0, width / interval)
        result_by_width[str(width)] = {
            "width_seconds": width,
            "expected_periodic_overlap_probability": expected,
            "status_windows": status_total,
            "status_windows_with_fetch": status,
            "control_windows": control_total,
            "control_windows_with_fetch": controls,
            "status_minus_control_probability": status / status_total - controls / control_total,
            "all_window_overlap_probability": total_exposed / total_windows,
            "all_window_minus_model_probability": total_exposed / total_windows - expected,
        }
    return {
        "ordinal": ordinal,
        "run_id": analysis["run_id"],
        "stack": stack,
        "scheduled_interval_seconds": interval,
        "widths": result_by_width,
        "inputs": {
            "plan": artifact(plan_path),
            "analysis": artifact(analysis_path),
            "capture": artifact(capture_path),
        },
    }


def summarize(rows: list[dict[str, Any]], interval: float) -> dict[str, Any]:
    by_width = {}
    deviations = []
    for width in WIDTHS_SECONDS:
        key = str(width)
        status_total = sum(row["widths"][key]["status_windows"] for row in rows)
        status_exposed = sum(row["widths"][key]["status_windows_with_fetch"] for row in rows)
        control_total = sum(row["widths"][key]["control_windows"] for row in rows)
        control_exposed = sum(row["widths"][key]["control_windows_with_fetch"] for row in rows)
        expected = min(1.0, width / interval)
        all_probability = (status_exposed + control_exposed) / (status_total + control_total)
        model_deviation = all_probability - expected
        deviations.append(model_deviation)
        by_width[key] = {
            "width_seconds": width,
            "width_to_interval_ratio": width / interval,
            "expected_periodic_overlap_probability": expected,
            "status_windows": status_total,
            "status_windows_with_fetch": status_exposed,
            "status_probability": status_exposed / status_total,
            "control_windows": control_total,
            "control_windows_with_fetch": control_exposed,
            "control_probability": control_exposed / control_total,
            "status_minus_control": mean_t_interval([
                row["widths"][key]["status_minus_control_probability"] for row in rows
            ]),
            "all_window_overlap_probability": all_probability,
            "all_window_minus_model": mean_t_interval([
                row["widths"][key]["all_window_minus_model_probability"] for row in rows
            ]),
            "saturated": expected == 1.0,
        }
    return {
        "runs": len(rows),
        "scheduled_interval_seconds": interval,
        "by_width": by_width,
        "model_fit_across_widths": {
            "mean_absolute_deviation": statistics.mean(abs(value) for value in deviations),
            "root_mean_squared_deviation": math.sqrt(statistics.mean(value * value for value in deviations)),
            "maximum_absolute_deviation": max(abs(value) for value in deviations),
        },
    }


def load_cell(
    *,
    plan_root: Path,
    result_root: Path,
    interval: float,
) -> dict[str, list[dict[str, Any]]]:
    index = json.loads((plan_root / "index.json").read_text())
    by_stack: dict[str, list[dict[str, Any]]] = {stack: [] for stack in STACKS}
    for record in index["runs"]:
        ordinal = int(record["ordinal"])
        for stack in STACKS:
            plan_path = plan_root / record["plans"][stack]["manifest"]
            directory = result_root / f"run-{ordinal:03d}" / stack
            row = analyze_run(
                ordinal=ordinal,
                stack=stack,
                interval=interval,
                plan_path=plan_path,
                directory=directory,
            )
            if row["run_id"] != record["run_id"]:
                raise SystemExit(f"run identity mismatch: {directory}")
            by_stack[stack].append(row)
    return by_stack


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--primary-plan-root", type=Path, required=True)
    parser.add_argument("--primary-result-root", type=Path, required=True)
    parser.add_argument("--extension-plan-root", type=Path, required=True)
    parser.add_argument("--extension-result-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    extension_index = json.loads((args.extension_plan_root / "index.json").read_text())
    cells: dict[float, dict[str, list[dict[str, Any]]]] = {}
    cells[5.0] = load_cell(
        plan_root=args.primary_plan_root,
        result_root=args.primary_result_root,
        interval=5.0,
    )
    for binding in extension_index["cells"]:
        interval = float(binding["scheduled_interval_seconds"])
        name = binding["cell"]
        cells[interval] = load_cell(
            plan_root=args.extension_plan_root / Path(binding["index"]).parent,
            result_root=args.extension_result_root / name,
            interval=interval,
        )

    summaries = {
        str(interval): {stack: summarize(rows[stack], interval) for stack in STACKS}
        for interval, rows in sorted(cells.items())
    }
    run_level = [
        row
        for interval in sorted(cells)
        for stack in STACKS
        for row in cells[interval][stack]
    ]
    max_deviation = max(
        summaries[str(interval)][stack]["model_fit_across_widths"]["maximum_absolute_deviation"]
        for interval in cells
        for stack in STACKS
    )
    apparent_nonzero = []
    for interval in sorted(cells):
        for stack in STACKS:
            for width in WIDTHS_SECONDS:
                interval_result = summaries[str(interval)][stack]["by_width"][str(width)]["status_minus_control"]
                lower, upper = interval_result["confidence_interval_90"]
                if lower > 0 or upper < 0:
                    apparent_nonzero.append({
                        "scheduled_interval_seconds": interval,
                        "stack": stack,
                        "width_seconds": width,
                        "estimate": interval_result["estimate"],
                        "confidence_interval_90": [lower, upper],
                        "interpretation": "post-result, multiplicity-unadjusted apparent difference under a known independent schedule",
                    })
    report = {
        "schema": "vc-unlinkability.scheduled-window-sensitivity/v1",
        "classification": "post-result-measurement-design-sensitivity-not-new-equivalence-test",
        "design": {
            "trial_centering": "condition-blind midpoint of each randomized two-second trial",
            "widths_seconds": list(WIDTHS_SECONDS),
            "intervals_seconds": sorted(cells),
            "model": "p_overlap(W,T)=min(1,W/T) for deterministic periodic retrieval with random phase",
            "primary_five_second_runs": 210,
            "extension_runs": 30,
            "total_runs": len(run_level),
            "uses_existing_admitted_evidence_only": True,
            "post_result_analysis": True,
        },
        "by_interval_and_stack": summaries,
        "run_level": run_level,
        "model_validation": {
            "maximum_absolute_aggregate_deviation_across_all_cells_and_widths": max_deviation,
            "two_second_two_second_window_saturates_by_construction": all(
                summaries["2.0"][stack]["by_width"]["2.0"]["saturated"]
                and summaries["2.0"][stack]["by_width"]["2.0"]["all_window_overlap_probability"] == 1.0
                for stack in STACKS
            ),
            "interpretation": (
                "Agreement supports the periodic-overlap baseline. Saturation at W>=T is a property of the "
                "measurement window and cannot by itself support a stronger privacy or equivalence claim."
            ),
        },
        "window_selection_warning": {
            "apparent_nonzero_descriptive_intervals": apparent_nonzero,
            "matched_stack_schedules_are_not_independent_replications": True,
            "interpretation": (
                "Searching window widths after observing results can select an apparent status-control difference "
                "even though the retrieval generator is structurally presentation-independent. The repeated "
                "two-second pattern across stacks reflects their shared signed schedules, not three independent signals."
            ),
            "recommended_design_rules": [
                "freeze the scoring width before outcome inspection",
                "avoid W greater than or equal to T when binary overlap is the endpoint",
                "cluster by independent schedule seed and do not count matched stacks as independent schedules",
                "apply multiplicity correction to any predeclared multi-width family",
                "report fetch localisation separately from presentation-event inference",
            ],
        },
        "inputs": {
            "primary_plan_index": artifact(args.primary_plan_root / "index.json"),
            "primary_progress": artifact(args.primary_result_root / "progress.jsonl"),
            "extension_plan_index": artifact(args.extension_plan_root / "index.json"),
            "extension_two_second_progress": artifact(args.extension_result_root / "t02000ms/progress.jsonl"),
            "extension_ten_second_progress": artifact(args.extension_result_root / "t10000ms/progress.jsonl"),
        },
        "source_sha256": sha256(Path(__file__)),
        "claim_boundary": (
            "Post-result sensitivity analysis over already admitted controlled-localhost evidence. It validates "
            "a measurement-window mechanism and diagnoses saturation; it is not preregistration, a new "
            "equivalence test, a product-default result, or deployment evidence."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
