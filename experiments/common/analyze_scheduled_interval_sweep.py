#!/usr/bin/env python3
"""Analyze the paired two-/ten-second post-confirmatory interval sweep."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import statistics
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
PLAN_DURATION_SECONDS = 95.5
FRESHNESS_TOLERANCE_SECONDS = 0.5


def mean_t_interval(values: list[float], confidence: float = 0.90) -> dict[str, Any]:
    from scipy.stats import t

    if len(values) < 2:
        raise ValueError("at least two run-level values are required")
    mean = statistics.mean(values)
    standard_error = statistics.stdev(values) / math.sqrt(len(values))
    critical = float(t.ppf((1 + confidence) / 2, len(values) - 1))
    return {
        "runs": len(values),
        "estimate": mean,
        "standard_error_clustered_by_run": standard_error,
        "confidence_interval_90": [
            mean - critical * standard_error,
            mean + critical * standard_error,
        ],
        "interpretation": "descriptive small-cell interval; not an equivalence test",
    }


def compact_run(row: dict[str, Any], ordinal: int, interval: float) -> dict[str, Any]:
    return {
        "ordinal": ordinal,
        "run_id": row["run_id"],
        "implementation": row["implementation"],
        "scheduled_interval_seconds": interval,
        "status_windows": row["status_windows"],
        "status_windows_with_fetch": row["status_windows_with_fetch"],
        "control_windows": row["control_windows"],
        "control_windows_with_fetch": row["control_windows_with_fetch"],
        "scheduled_fetches_in_observation_block": row["scheduled_fetches_in_observation_block"],
        "response_body_bytes": row["response_body_bytes"],
        "revoked_presentations": row["revoked_presentations"],
        "revoked_correct": row["revoked_correct"],
        "stale_revoked_acceptances": row["stale_revoked_acceptances"],
        "revocation_refresh_delay_seconds": row["revocation_refresh_delay_seconds"],
        "fetch_localisation": row["fetch_localisation"],
        "presentation_localisation": row["presentation_localisation"],
        "presentation_latency_ms": row["presentation_latency_ms"],
        "inputs": row["inputs"],
    }


def summarize(rows: list[dict[str, Any]], interval: float) -> dict[str, Any]:
    status = sum(row["status_windows"] for row in rows)
    controls = sum(row["control_windows"] for row in rows)
    status_fetch = sum(row["status_windows_with_fetch"] for row in rows)
    control_fetch = sum(row["control_windows_with_fetch"] for row in rows)
    run_differences = [
        row["status_windows_with_fetch"] / row["status_windows"]
        - row["control_windows_with_fetch"] / row["control_windows"]
        for row in rows
    ]
    observation_seconds = len(rows) * PLAN_DURATION_SECONDS
    delays = [row["revocation_refresh_delay_seconds"] for row in rows]
    fetch_predicted = sum(row["fetch_localisation"]["predicted_events"] for row in rows)
    fetch_matched = sum(row["fetch_localisation"]["matched_events"] for row in rows)
    presentation_predicted = sum(row["presentation_localisation"]["predicted_events"] for row in rows)
    presentation_matched = sum(row["presentation_localisation"]["matched_events"] for row in rows)
    scheduled_fetches = sum(row["scheduled_fetches_in_observation_block"] for row in rows)
    response_bytes = sum(row["response_body_bytes"] for row in rows)
    revoked = sum(row["revoked_presentations"] for row in rows)
    revoked_correct = sum(row["revoked_correct"] for row in rows)
    run_latency_medians = [row["presentation_latency_ms"]["median"] for row in rows]
    run_latency_p95s = [row["presentation_latency_ms"]["p95"] for row in rows]
    return {
        "runs": len(rows),
        "status_windows": status,
        "status_windows_with_fetch": status_fetch,
        "status_window_fetch_probability": status_fetch / status,
        "control_windows": controls,
        "control_windows_with_fetch": control_fetch,
        "control_window_fetch_probability": control_fetch / controls,
        "status_minus_control_fetch_probability": mean_t_interval(run_differences),
        "equivalence_test_performed": False,
        "scheduled_fetches_in_observation_blocks": scheduled_fetches,
        "scheduled_fetch_rate_per_second": scheduled_fetches / observation_seconds,
        "response_body_bytes_including_one_bootstrap_per_run": response_bytes,
        "response_body_byte_rate_per_second_including_bootstrap": response_bytes / observation_seconds,
        "revoked_presentations": revoked,
        "revoked_correct": revoked_correct,
        "stale_revoked_acceptances": revoked - revoked_correct,
        "revocation_correctness_rate": revoked_correct / revoked,
        "presentation_latency_ms_median_of_run_medians_and_p95s": {
            "median": statistics.median(run_latency_medians),
            "p95": statistics.median(run_latency_p95s),
        },
        "revocation_refresh_delay_seconds": {
            "minimum": min(delays),
            "median": statistics.median(delays),
            "maximum": max(delays),
            "predeclared_upper_bound": interval + FRESHNESS_TOLERANCE_SECONDS,
            "all_runs_within_bound": all(0 <= value <= interval + FRESHNESS_TOLERANCE_SECONDS for value in delays),
        },
        "fetch_localisation": {
            "matched": fetch_matched,
            "predicted": fetch_predicted,
            "precision": fetch_matched / fetch_predicted,
            "recall": fetch_matched / scheduled_fetches,
        },
        "presentation_localisation": {
            "matched": presentation_matched,
            "predicted": presentation_predicted,
            "precision": presentation_matched / presentation_predicted,
            "recall": presentation_matched / status,
        },
    }


def read_progress(path: Path) -> dict[str, Any]:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    completed = [row for row in rows if row["event"] == "completed"]
    failures = [row for row in completed if int(row["exit_code"]) != 0]
    return {
        "ledger": artifact(path),
        "completed_attempts": len(completed),
        "successful_attempts": sum(int(row["exit_code"]) == 0 for row in completed),
        "failed_attempts": [
            {
                "ordinal": row["ordinal"],
                "stack": row["stack"],
                "exit_code": row["exit_code"],
                "at": row["at"],
                "admitted": False,
                "note": "The batch log path was reused by the successful retry, so the original failure text is not retained.",
            }
            for row in failures
        ],
    }


def load_extension_cell(
    plan_root: Path,
    result_root: Path,
    binding: dict[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]], dict[str, Any]]:
    cell_plan_root = plan_root / Path(binding["index"]).parent
    cell_result_root = result_root / binding["cell"]
    index = json.loads((cell_plan_root / "index.json").read_text())
    interval = float(binding["scheduled_interval_seconds"])
    by_stack: dict[str, list[dict[str, Any]]] = {stack: [] for stack in STACKS}
    run_level = []
    for record in index["runs"]:
        ordinal = int(record["ordinal"])
        for stack in STACKS:
            directory = cell_result_root / f"run-{ordinal:03d}" / stack
            required = [directory / name for name in ("analysis.json", "capture.json", "admission-audit.json", "packets.txt")]
            if not all(path.is_file() for path in required):
                raise SystemExit(f"incomplete extension result: {binding['cell']} run {ordinal} {stack}")
            plan_path = cell_plan_root / record["plans"][stack]["manifest"]
            plan_audit = audit_run(manifest_path=plan_path)
            if not plan_audit["manifest_signature_valid"]:
                raise SystemExit(f"invalid plan signature: {plan_path}")
            admission = json.loads((directory / "admission-audit.json").read_text())
            if not admission.get("ok") or not admission.get("admission_ready") or not admission.get("manifest_signature_valid"):
                raise SystemExit(f"failed admission: {binding['cell']} run {ordinal} {stack}")
            analysis = json.loads((directory / "analysis.json").read_text())
            if analysis["run_id"] != record["run_id"] or float(analysis["scheduled_interval_seconds"]) != interval:
                raise SystemExit(f"plan/result identity mismatch: {binding['cell']} run {ordinal} {stack}")
            if analysis["signed_plan_manifest_sha256"] != sha256(plan_path):
                raise SystemExit(f"plan/result hash mismatch: {binding['cell']} run {ordinal} {stack}")
            entry = {
                "id": f"interval-extension-{binding['cell']}-{ordinal:03d}-{stack}",
                "implementation": stack,
                "origin_port": PORTS[stack],
                "analysis": str((directory / "analysis.json").relative_to(cell_result_root)),
                "capture": str((directory / "capture.json").relative_to(cell_result_root)),
                "transcript": str((directory / "packets.txt").relative_to(cell_result_root)),
            }
            analyzed = analyze_run(cell_result_root, entry, RULE)
            compact = compact_run(analyzed, ordinal, interval)
            by_stack[stack].append(compact)
            run_level.append(compact)
    return by_stack, run_level, read_progress(cell_result_root / "progress.jsonl")


def primary_reference(path: Path) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    primary = json.loads(path.read_text())
    if primary["classification"] != "confirmatory-result" or primary["completed_matched_seeds"] != 70:
        raise SystemExit("the five-second reference is not a complete confirmatory result")
    by_stack: dict[str, list[dict[str, Any]]] = {stack: [] for stack in STACKS}
    for record in primary["completed_runs"]:
        for stack in STACKS:
            by_stack[stack].append({"ordinal": record["ordinal"], **record["stacks"][stack]})
    return by_stack, primary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--primary-result", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root_index = json.loads((args.plan_root / "index.json").read_text())
    if root_index["intervals_seconds"] != [2.0, 10.0] or not root_index["primary_evidence_excluded"]:
        raise SystemExit("unexpected extension plan scope")

    extension_rows: dict[float, dict[str, list[dict[str, Any]]]] = {}
    run_level = []
    attempt_audit = {}
    for binding in root_index["cells"]:
        interval = float(binding["scheduled_interval_seconds"])
        by_stack, cell_runs, attempts = load_extension_cell(args.plan_root, args.result_root, binding)
        extension_rows[interval] = by_stack
        run_level.extend(cell_runs)
        attempt_audit[binding["cell"]] = attempts

    primary_rows, primary = primary_reference(args.primary_result)
    summaries = {
        "2": {stack: summarize(extension_rows[2.0][stack], 2.0) for stack in STACKS},
        "10": {stack: summarize(extension_rows[10.0][stack], 10.0) for stack in STACKS},
    }
    reference = {stack: summarize(primary_rows[stack], 5.0) for stack in STACKS}
    paired_comparisons = {}
    mechanism_checks = {}
    for stack in STACKS:
        t2 = sorted(extension_rows[2.0][stack], key=lambda row: row["ordinal"])
        t10 = sorted(extension_rows[10.0][stack], key=lambda row: row["ordinal"])
        if [(row["ordinal"], row["run_id"]) for row in t2] != [(row["ordinal"], row["run_id"]) for row in t10]:
            raise SystemExit(f"result pairing mismatch: {stack}")
        delay_differences = [
            high["revocation_refresh_delay_seconds"] - low["revocation_refresh_delay_seconds"]
            for low, high in zip(t2, t10)
        ]
        exposure_differences = [
            (
                low["status_windows_with_fetch"] / low["status_windows"]
                - low["control_windows_with_fetch"] / low["control_windows"]
            )
            - (
                high["status_windows_with_fetch"] / high["status_windows"]
                - high["control_windows_with_fetch"] / high["control_windows"]
            )
            for low, high in zip(t2, t10)
        ]
        paired_comparisons[stack] = {
            "ten_minus_two_second_refresh_delay": mean_t_interval(delay_differences),
            "two_minus_ten_second_status_control_risk_difference": mean_t_interval(exposure_differences),
            "scheduled_fetch_rate_ratio_two_over_ten": (
                summaries["2"][stack]["scheduled_fetch_rate_per_second"]
                / summaries["10"][stack]["scheduled_fetch_rate_per_second"]
            ),
            "response_body_byte_rate_ratio_two_over_ten": (
                summaries["2"][stack]["response_body_byte_rate_per_second_including_bootstrap"]
                / summaries["10"][stack]["response_body_byte_rate_per_second_including_bootstrap"]
            ),
            "expected_interval_ratio_ten_over_two": 5.0,
        }
        curve = [summaries["2"][stack], reference[stack], summaries["10"][stack]]
        mechanism_checks[stack] = {
            "intervals_seconds": [2.0, 5.0, 10.0],
            "scheduled_fetch_rates_per_second": [row["scheduled_fetch_rate_per_second"] for row in curve],
            "response_body_byte_rates_per_second_including_bootstrap": [
                row["response_body_byte_rate_per_second_including_bootstrap"] for row in curve
            ],
            "retrieval_load_strictly_decreases_with_interval": all(
                curve[index]["response_body_byte_rate_per_second_including_bootstrap"]
                > curve[index + 1]["response_body_byte_rate_per_second_including_bootstrap"]
                for index in range(2)
            ),
            "extension_refresh_bounds_hold": (
                summaries["2"][stack]["revocation_refresh_delay_seconds"]["all_runs_within_bound"]
                and summaries["10"][stack]["revocation_refresh_delay_seconds"]["all_runs_within_bound"]
            ),
            "primary_five_second_point_is_reference_only": True,
        }

    total_failures = sum(len(cell["failed_attempts"]) for cell in attempt_audit.values())
    report = {
        "schema": "vc-unlinkability.scheduled-interval-extension-result/v1",
        "classification": "completed-post-confirmatory-paired-interval-robustness-result",
        "design": {
            "extension_intervals_seconds": [2.0, 10.0],
            "fresh_paired_seeds": 5,
            "stacks": list(STACKS),
            "admitted_extension_stack_runs": len(run_level),
            "admitted_extension_windows": len(run_level) * 36,
            "primary_five_second_runs_included_in_extension_inference": False,
        },
        "by_extension_interval_and_stack": summaries,
        "paired_extension_comparisons": paired_comparisons,
        "five_second_primary_reference_not_reanalyzed_as_extension": reference,
        "predeclared_mechanism_checks": mechanism_checks,
        "run_level_extension_results": run_level,
        "attempt_audit": {
            "by_cell": attempt_audit,
            "failed_pre_admission_attempts": total_failures,
            "all_30_planned_stack_runs_eventually_admitted": len(run_level) == 30,
        },
        "observer_input": "continuous issuer-path TLS packet transcripts without presentation windows",
        "payload_decryption_performed": False,
        "localisation_rule": RULE,
        "inputs": {
            "extension_plan_index": artifact(args.plan_root / "index.json"),
            "primary_result": artifact(args.primary_result),
            "primary_result_classification": primary["classification"],
        },
        "source_sha256": {
            "analyzer": sha256(Path(__file__)),
            "scheduled_run_analyzer": sha256(Path(__file__).with_name("analyze_cross_stack_scheduled.py")),
            "plan_auditor": sha256(Path(__file__).with_name("check_pilot_run.py")),
        },
        "claim_boundary": (
            "Completed fresh-seed paired two-/ten-second post-confirmatory robustness result on three controlled "
            "localhost experimental integrations. The five-second result is shown only as a separately completed "
            "reference point. Five-run extension intervals describe mechanism sensitivity and are not powered "
            "equivalence tests, product defaults, deployment evidence, global-observer results, or a general "
            "VC-unlinkability claim."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
