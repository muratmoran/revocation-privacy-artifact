#!/usr/bin/env python3
"""Analyze fully prospective three-stack presentation-robustness replication."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import statistics
import sys
from typing import Any

from scipy.stats import t

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.analyze_cross_stack_pilot import artifact, sha256
from experiments.common.analyze_cross_stack_presentation_robustness import (
    STACKS,
    analyze_run as analyze_bound_run,
    read_jsonl,
    summarize_stack,
)


PATH_KEYS = {"path", "plan", "output", "log"}


def relative(project: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(project))
    except ValueError:
        return str(path.resolve())


def normalize_paths(value: Any, project: Path, key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {child_key: normalize_paths(child, project, child_key) for child_key, child in value.items()}
    if isinstance(value, list):
        return [normalize_paths(child, project) for child in value]
    if key in PATH_KEYS and isinstance(value, str):
        path = Path(value)
        return relative(project, path) if path.is_absolute() else value
    return value


def mean_t_95(values: list[float]) -> dict[str, Any]:
    if len(values) < 2:
        raise ValueError("at least two independent runs are required")
    estimate = statistics.mean(values)
    standard_error = statistics.stdev(values) / math.sqrt(len(values))
    critical = float(t.ppf(0.975, len(values) - 1))
    return {
        "runs": len(values),
        "estimate": estimate,
        "standard_error_clustered_by_run": standard_error,
        "confidence_interval_95": [
            estimate - critical * standard_error,
            estimate + critical * standard_error,
        ],
    }


def adapted_binding(
    *, raw: dict[str, Any], stack: str, plan_root: Path, result_root: Path, project: Path
) -> dict[str, Any]:
    record = raw["plans"][stack]
    binding: dict[str, Any] = {
        "ordinal": raw["ordinal"],
        "run_id": record["run_id"],
        "plans": raw["plans"],
    }
    if stack == "edc":
        binding["edc_reference"] = {
            "manifest": relative(project, plan_root / record["manifest"]),
            "result_directory": relative(
                project,
                result_root / f"run-{int(raw['ordinal']):03d}" / "edc",
            ),
        }
    return binding


def validate_edc_sources(index: dict[str, Any], directory: Path) -> None:
    analysis = json.loads((directory / "analysis.json").read_text())
    expected = {
        "admission_adapter": "edc_admission_adapter",
        "base_executor": "edc_base_executor",
        "base_pilot_shell": "edc_base_pilot_shell",
        "controlled_origin": "controlled_origin",
        "fixture_generator": "edc_fixture_generator",
        "lifecycle_controller": "lifecycle_controller",
        "robustness_shell": "edc_robustness_shell",
        "robustness_wrapper": "edc_robustness_wrapper",
        "scheduler": "edc_scheduler",
    }
    for analysis_name, index_name in expected.items():
        if analysis["source_sha256"].get(analysis_name) != index["source_sha256"][index_name]:
            raise SystemExit(f"stale EDC analysis source {analysis_name}: {directory}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    index_path = args.plan_root / "index.json"
    index = json.loads(index_path.read_text())
    if index["stacks"] != list(STACKS) or int(index["runs_per_stack"]) != 12:
        raise SystemExit("unexpected prospective three-stack design")
    if index["schedule_pairing_across_stacks"] or index["prior_runs_included"]:
        raise SystemExit("prospective schedules are not independent and fresh")
    decision = index["predeclared_analysis"]
    if float(decision["replication_bound"]) != 0.30:
        raise SystemExit("unexpected prospective recall bound")

    progress_path = args.result_root / "progress.jsonl"
    progress = read_jsonl(progress_path)
    completed = [row for row in progress if row.get("event") == "completed"]
    successful = [row for row in completed if row.get("exit_code") == 0]
    failed = [row for row in completed if row.get("exit_code") != 0]
    if len(successful) != 36:
        raise SystemExit("prospective execution ledger does not contain 36 successful runs")

    rows = []
    for raw in index["runs"]:
        for stack in STACKS:
            row = analyze_bound_run(
                index=index,
                binding=adapted_binding(
                    raw=raw,
                    stack=stack,
                    plan_root=args.plan_root,
                    result_root=args.result_root,
                    project=project,
                ),
                stack=stack,
                plan_root=args.plan_root,
                result_root=args.result_root,
                project=project,
            )
            if stack == "edc":
                validate_edc_sources(
                    index,
                    args.result_root / f"run-{int(raw['ordinal']):03d}" / "edc",
                )
            rows.append(normalize_paths(row, project))

    by_stack = {stack: [row for row in rows if row["stack"] == stack] for stack in STACKS}
    bound = float(decision["freshness_sentinels"]["maximum_refresh_delay_seconds"])
    summaries = {stack: summarize_stack(stack_rows, bound) for stack, stack_rows in by_stack.items()}
    replication = {}
    recall_bound = float(decision["replication_bound"])
    fetch_recall_min = float(
        decision["fetch_localisation_sentinels"]["minimum_pooled_recall_per_stack"]
    )
    fetch_precision_min = float(
        decision["fetch_localisation_sentinels"]["minimum_pooled_precision_per_stack"]
    )
    for stack, stack_rows in by_stack.items():
        interval = mean_t_95(
            [float(row["status_presentation_inference"]["recall"]) for row in stack_rows]
        )
        summary = summaries[stack]
        primary_pass = interval["confidence_interval_95"][1] < recall_bound
        fetch_pass = (
            summary["status_fetch_localisation"]["recall"] >= fetch_recall_min
            and summary["status_fetch_localisation"]["precision"] >= fetch_precision_min
        )
        freshness_pass = (
            summary["freshness"]["delay_seconds"]["all_runs_within_bound"]
            and summary["freshness"]["revoked_after_refresh"]["correct"]
            == summary["freshness"]["revoked_after_refresh"]["presentations"]
        )
        replication[stack] = {
            "status_presentation_recall_run_clustered_95": interval,
            "upper_bound_below_0_30": primary_pass,
            "fetch_localisation_sentinel_pass": fetch_pass,
            "freshness_sentinel_pass": freshness_pass,
            "stack_replication_pass": primary_pass and fetch_pass and freshness_pass,
        }
    overall = all(replication[stack]["stack_replication_pass"] for stack in STACKS)

    report = {
        "schema": "vc-unlinkability.prospective-cross-stack-presentation-summary/v1",
        "classification": "completed-fully-prospective-three-stack-presentation-transport-replication",
        "design": {
            "stacks": list(STACKS),
            "fresh_independent_runs_per_stack": 12,
            "total_new_stack_runs": 36,
            "total_new_windows": 1296,
            "schedule_pairing_across_stacks": False,
            "prior_runs_included": False,
            "scheduled_interval_seconds": 5.0,
            "window_seconds": 2.0,
            "equivalence_test_performed": False,
        },
        "execution_ledger": {
            "successful_attempts": len(successful),
            "failed_attempts_before_admission": len(failed),
            "failed_attempts": normalize_paths(failed, project),
        },
        "by_stack": summaries,
        "prospective_replication_decision": {
            "bound": recall_bound,
            "interval": "two-sided run-clustered 95% Student-t",
            "family_rule": decision["family_rule"],
            "by_stack": replication,
            "all_three_stacks_pass": overall,
        },
        "transport_intervention": index["transport_intervention"],
        "observer_input": "continuous TLS packet transcripts without presentation windows or payload decryption",
        "runs": rows,
        "inputs": {
            "signed_plan_index": normalize_paths(artifact(index_path), project),
            "execution_progress": normalize_paths(artifact(progress_path), project),
            "power_plan": index["power_plan"],
        },
        "source_sha256": sha256(Path(__file__)),
        "claim_boundary": (
            "All 36 independent schedules were signed before collection. Passing the frozen "
            "intersection rule supports a controlled-localhost three-stack replication that "
            "scheduled TLS events are a weak presentation oracle at the 0.30 recall bound while "
            "remaining fetch-visible and fresh within six seconds. It is not an equivalence test, "
            "native-product policy, packet-loss result, Internet/mobile estimate, global-observer "
            "guarantee, or general unlinkability claim."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
