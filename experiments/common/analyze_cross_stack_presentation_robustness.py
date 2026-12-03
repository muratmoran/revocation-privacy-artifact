#!/usr/bin/env python3
"""Analyze the fixed-reference three-stack presentation robustness extension."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import statistics
import sys
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.analyze_cross_stack_pilot import artifact, epoch, localize, match, sha256
from experiments.common.analyze_scheduled_window_sensitivity import mean_t_interval


STACKS = ("edc", "spruceid", "procivis")
PORTS = {"edc": 39401, "spruceid": 39501, "procivis": 39511}
PCAPS = {
    "edc": "edc-presentation-robustness.pcap",
    "spruceid": "spruceid-presentation-robustness.pcap",
    "procivis": "procivis-presentation-robustness.pcap",
}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def window_start(row: dict[str, Any]) -> float:
    return float(row["window_start_epoch"]) if "window_start_epoch" in row else epoch(row["window_started_at"])


def window_end(row: dict[str, Any]) -> float:
    return float(row["window_end_epoch"]) if "window_end_epoch" in row else epoch(row["window_ended_at"])


def action_start(row: dict[str, Any]) -> float:
    return float(row["action_started_epoch"]) if "action_started_epoch" in row else epoch(row["action_started_at"])


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def require_artifact(path: Path, recorded: dict[str, Any], label: str) -> None:
    if path.name != recorded["path"] or sha256(path) != recorded["sha256"]:
        raise SystemExit(f"stale {label}: {path}")


def expected_sources(index: dict[str, Any], stack: str) -> dict[str, str]:
    sources = index["source_sha256"]
    if stack == "spruceid":
        return {
            "base_executor": sources["spruceid_base_executor"],
            "robustness_wrapper": sources["spruceid_robustness_wrapper"],
            "robustness_shell": sources["spruceid_robustness_shell"],
            "verifier": sources["spruceid_verifier"],
            "verify_wrapper": sources["spruceid_verify_wrapper"],
            "common_runner": sources["spruceid_common_runner"],
            "scheduler": sources["spruceid_scheduler"],
            "lifecycle_controller": sources["lifecycle_controller"],
            "controlled_origin": sources["controlled_origin"],
        }
    if stack == "procivis":
        return {
            "base_analyzer": sources["procivis_base_analyzer"],
            "robustness_wrapper": sources["procivis_robustness_wrapper"],
            "robustness_shell": sources["procivis_robustness_shell"],
            "presentation_control": sources["procivis_presentation_control"],
            "integration_patch": sources["procivis_integration_patch"],
            "scheduled_patch": sources["procivis_scheduled_patch"],
            "scheduler": sources["procivis_scheduler"],
            "lifecycle_controller": sources["lifecycle_controller"],
            "controlled_origin": sources["controlled_origin"],
        }
    return {}


def analyze_run(
    *,
    index: dict[str, Any],
    binding: dict[str, Any],
    stack: str,
    plan_root: Path,
    result_root: Path,
    project: Path,
) -> dict[str, Any]:
    ordinal = int(binding["ordinal"])
    if stack == "edc":
        plan_path = project / binding["edc_reference"]["manifest"]
        directory = project / binding["edc_reference"]["result_directory"]
    else:
        plan_path = plan_root / binding["plans"][stack]["manifest"]
        directory = result_root / f"run-{ordinal:03d}" / stack
    paths = {
        "analysis": directory / "analysis.json",
        "capture": directory / "capture.json",
        "admission": directory / "admission-audit.json",
        "origin": directory / "origin.jsonl",
        "scheduler": directory / "scheduler.jsonl",
        "cover": directory / "cover.jsonl",
        "proxy": directory / "proxy.jsonl",
        "lifecycle": directory / "lifecycle-controller.jsonl",
        "transcript": directory / "packets.txt",
        "tls_view": directory / "tls-view.jsonl",
        "pcap": directory / PCAPS[stack],
        "start_epoch": directory / "start-epoch.txt",
    }
    if stack in {"edc", "spruceid"}:
        paths["origin_presentation"] = directory / "origin-presentation.jsonl"
    if stack in {"edc", "procivis"}:
        paths["mirror"] = directory / "mirror.jsonl"
    missing = [str(path) for path in paths.values() if not path.is_file()]
    if missing:
        raise SystemExit("incomplete robustness run: " + ", ".join(missing))

    analysis = json.loads(paths["analysis"].read_text())
    capture = json.loads(paths["capture"].read_text())
    admission = json.loads(paths["admission"].read_text())
    manifest = json.loads(plan_path.read_text())
    if not (admission.get("ok") and admission.get("admission_ready") and admission.get("manifest_signature_valid")):
        raise SystemExit(f"failed signed admission: {directory}")
    if manifest["implementation"] != stack or analysis["run_id"] != binding["run_id"]:
        raise SystemExit(f"plan/result identity mismatch: {directory}")
    if analysis["signed_plan_manifest_sha256"] != sha256(plan_path):
        raise SystemExit(f"plan/result digest mismatch: {directory}")
    require_artifact(paths["analysis"], capture["analysis"], "capture analysis")
    require_artifact(paths["origin"], capture["origin_view"], "capture origin")
    require_artifact(paths["pcap"], capture["pcap"], "capture pcap")
    require_artifact(paths["transcript"], capture["packet_transcript"], "capture transcript")
    require_artifact(paths["tls_view"], capture["tls_only_view"], "capture TLS view")
    if "origin_presentation" in paths and analysis["origin_view_sha256"] != sha256(paths["origin_presentation"]):
        raise SystemExit(f"presentation-end origin snapshot mismatch: {directory}")
    if stack == "procivis" and analysis["origin_view_sha256"] != sha256(paths["origin"]):
        raise SystemExit(f"Procivis origin digest mismatch: {directory}")
    if "mirror" in paths and analysis["mirror_view_sha256"] != sha256(paths["mirror"]):
        raise SystemExit(f"mirror digest mismatch: {directory}")
    for name, digest in expected_sources(index, stack).items():
        if analysis["source_sha256"].get(name) != digest:
            raise SystemExit(f"stale {stack} analysis source {name}: {directory}")

    scheduler = read_jsonl(paths["scheduler"])
    cover = read_jsonl(paths["cover"])
    lifecycle = read_jsonl(paths["lifecycle"])
    origin = read_jsonl(paths["origin"])
    proxy = read_jsonl(paths["proxy"])
    ticks = int(manifest["design"]["expected_scheduler_ticks"])
    if len(scheduler) != ticks + 1 or len(cover) != ticks:
        raise SystemExit(f"incomplete scheduler/cover log: {directory}")
    if any(row["presentation_schedule_received"] or row["lifecycle_schedule_received"] for row in scheduler + cover):
        raise SystemExit(f"scheduler/cover separation failed: {directory}")
    if len(lifecycle) != 3 or any(row["presentation_schedule_received"] for row in lifecycle):
        raise SystemExit(f"lifecycle separation failed: {directory}")
    closed = [row for row in proxy if row.get("event") == "connection_closed"]
    if not closed or any(row.get("tls_terminated") is not False for row in closed) or any(row.get("event") == "connect_error" for row in proxy):
        raise SystemExit(f"proxy transparency/connectivity failed: {directory}")

    status_origin = [row for row in origin if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"]
    health_origin = [row for row in origin if row.get("resource_kind") == "health" and row.get("method") == "GET"]
    if len(status_origin) != len(scheduler) or len(health_origin) != len(cover):
        raise SystemExit(f"origin/log request count mismatch: {directory}")
    windows = analysis["windows"]
    interval_start = min(window_start(row) for row in windows)
    interval_end = max(window_end(row) for row in windows)
    status_times = [epoch(row["observed_at"]) for row in status_origin if interval_start <= epoch(row["observed_at"]) <= interval_end]
    health_times = [epoch(row["observed_at"]) for row in health_origin if interval_start <= epoch(row["observed_at"]) <= interval_end]
    rule = index["predeclared_analysis"]["tls_localisation_rule"]
    events = localize(
        paths["transcript"],
        PORTS[stack],
        interval_start,
        interval_end,
        float(rule["server_to_client_byte_threshold"]),
        float(rule["maximum_interpacket_cluster_gap_ms"]) / 1000,
    )
    predicted = [row["timestamp"] for row in events]
    tolerance = float(rule["evaluation_match_tolerance_ms"]) / 1000
    status_windows = [row for row in windows if row["condition"] == "presentation_status"]
    controls = [row for row in windows if row["condition"] != "presentation_status"]
    status_presentations = [action_start(row) for row in status_windows]
    all_presentations = [action_start(row) for row in windows if row["condition"] != "null"]

    transition = next(row["applied_epoch_seconds"] for row in lifecycle if row["lifecycle_phase"] == "revoked")
    refresh = min(
        row["completed_epoch_seconds"]
        for row in scheduler
        if row["kind"] == "scheduled_tick" and row["completed_epoch_seconds"] >= transition
    )
    delay = refresh - transition
    bound = float(index["predeclared_analysis"]["freshness_bound_seconds"])
    if delay < 0 or delay > bound:
        raise SystemExit(f"refresh outside frozen bound: {directory}")
    revoked = [row for row in status_windows if row["lifecycle_phase"] == "revoked"]
    revoked_pre = [row for row in revoked if action_start(row) < refresh]
    revoked_post = [row for row in revoked if action_start(row) >= refresh]
    if any(row["freshness_correct"] is not True for row in revoked_post):
        raise SystemExit(f"post-refresh revoked decision incorrect: {directory}")
    if "mirror" in paths and analysis["mirror_status_fetches"] != len(status_windows):
        raise SystemExit(f"native mirror did not receive every status presentation: {directory}")

    status_exposed = sum(row["origin_gets"] > 0 for row in status_windows)
    control_exposed = sum(row["origin_gets"] > 0 for row in controls)
    latencies = [float(row["action_duration_ms"]) for row in status_windows]
    return {
        "ordinal": ordinal,
        "stack": stack,
        "run_id": analysis["run_id"],
        "status_windows": len(status_windows),
        "status_windows_with_fetch": status_exposed,
        "control_windows": len(controls),
        "control_windows_with_fetch": control_exposed,
        "status_minus_control_fetch_probability": status_exposed / len(status_windows) - control_exposed / len(controls),
        "all_window_overlap_probability": (status_exposed + control_exposed) / (len(status_windows) + len(controls)),
        "scheduled_fetches_total": len(status_origin),
        "scheduled_fetches_in_observation_block": len(status_times),
        "cover_requests_total": len(health_origin),
        "cover_requests_in_observation_block": len(health_times),
        "status_fetch_localisation": match(predicted, status_times, tolerance),
        "cover_event_localisation": match(predicted, health_times, tolerance),
        "status_presentation_inference": match(predicted, status_presentations, tolerance),
        "all_presentation_inference": match(predicted, all_presentations, tolerance),
        "revocation_refresh_delay_seconds": delay,
        "revoked_presentations_before_refresh": len(revoked_pre),
        "revoked_correct_before_refresh": sum(row["freshness_correct"] is True for row in revoked_pre),
        "revoked_presentations_after_refresh": len(revoked_post),
        "revoked_correct_after_refresh": sum(row["freshness_correct"] is True for row in revoked_post),
        "presentation_latency_ms": {"median": statistics.median(latencies), "p95": percentile(latencies, 0.95)},
        "proxy_connections_closed": len(closed),
        "inputs": {name: artifact(path) for name, path in paths.items()},
    }


def pooled_match(rows: list[dict[str, Any]], endpoint: str) -> dict[str, Any]:
    predicted = sum(row[endpoint]["predicted_events"] for row in rows)
    actual = sum(row[endpoint]["actual_events"] for row in rows)
    matched = sum(row[endpoint]["matched_events"] for row in rows)
    return {
        "predicted_events": predicted,
        "actual_events": actual,
        "matched_events": matched,
        "false_events": predicted - matched,
        "missed_events": actual - matched,
        "precision": matched / predicted if predicted else None,
        "recall": matched / actual if actual else None,
    }


def summarize_stack(rows: list[dict[str, Any]], bound: float) -> dict[str, Any]:
    differences = [row["status_minus_control_fetch_probability"] for row in rows]
    overlap = [row["all_window_overlap_probability"] for row in rows]
    delays = [row["revocation_refresh_delay_seconds"] for row in rows]
    status_total = sum(row["status_windows"] for row in rows)
    status_exposed = sum(row["status_windows_with_fetch"] for row in rows)
    control_total = sum(row["control_windows"] for row in rows)
    control_exposed = sum(row["control_windows_with_fetch"] for row in rows)
    return {
        "runs": len(rows),
        "status_windows": status_total,
        "status_windows_with_fetch": status_exposed,
        "status_fetch_probability": status_exposed / status_total,
        "control_windows": control_total,
        "control_windows_with_fetch": control_exposed,
        "control_fetch_probability": control_exposed / control_total,
        "status_minus_control_run_clustered_90": mean_t_interval(differences),
        "all_window_overlap_run_clustered_90": mean_t_interval(overlap),
        "status_fetch_localisation": pooled_match(rows, "status_fetch_localisation"),
        "cover_event_localisation": pooled_match(rows, "cover_event_localisation"),
        "status_presentation_inference": pooled_match(rows, "status_presentation_inference"),
        "all_presentation_inference": pooled_match(rows, "all_presentation_inference"),
        "freshness": {
            "bound_seconds": bound,
            "delay_seconds": {"minimum": min(delays), "median": statistics.median(delays), "maximum": max(delays), "all_runs_within_bound": all(0 <= value <= bound for value in delays)},
            "revoked_before_refresh": {"correct": sum(row["revoked_correct_before_refresh"] for row in rows), "presentations": sum(row["revoked_presentations_before_refresh"] for row in rows)},
            "revoked_after_refresh": {"correct": sum(row["revoked_correct_after_refresh"] for row in rows), "presentations": sum(row["revoked_presentations_after_refresh"] for row in rows)},
        },
        "transport": {
            "scheduled_fetches": sum(row["scheduled_fetches_total"] for row in rows),
            "cover_requests": sum(row["cover_requests_total"] for row in rows),
            "proxy_connections_closed": sum(row["proxy_connections_closed"] for row in rows),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    index_path = args.plan_root / "index.json"
    index = json.loads(index_path.read_text())
    if index["stacks"] != list(STACKS) or len(index["runs"]) != 10:
        raise SystemExit("unexpected cross-stack robustness design")
    progress_path = args.result_root / "progress.jsonl"
    progress = read_jsonl(progress_path)
    completed = [row for row in progress if row.get("event") == "completed"]
    successful = [row for row in completed if row.get("exit_code") == 0]
    failed = [row for row in completed if row.get("exit_code") != 0]
    if len(successful) != 20:
        raise SystemExit("new-stack execution ledger is incomplete")

    all_rows = [
        analyze_run(index=index, binding=binding, stack=stack, plan_root=args.plan_root, result_root=args.result_root, project=project)
        for binding in index["runs"]
        for stack in STACKS
    ]
    by_stack = {stack: [row for row in all_rows if row["stack"] == stack] for stack in STACKS}
    bound = float(index["predeclared_analysis"]["freshness_bound_seconds"])
    summaries = {stack: summarize_stack(rows, bound) for stack, rows in by_stack.items()}
    by_identity = {(row["ordinal"], row["stack"]): row for row in all_rows}
    paired = {}
    for left, right in (("spruceid", "edc"), ("procivis", "edc"), ("procivis", "spruceid")):
        values = [
            by_identity[(ordinal, left)]["status_minus_control_fetch_probability"]
            - by_identity[(ordinal, right)]["status_minus_control_fetch_probability"]
            for ordinal in range(1, 11)
        ]
        paired[f"{left}_minus_{right}"] = mean_t_interval(values)
    report = {
        "schema": "vc-unlinkability.cross-stack-presentation-robustness-summary/v1",
        "classification": "completed-fixed-reference-three-stack-presentation-transport-robustness-extension",
        "design": {
            "stacks": list(STACKS),
            "paired_schedule_seeds": 10,
            "newly_collected_stack_runs": 20,
            "fixed_reference_edc_runs": 10,
            "total_stack_runs": 30,
            "total_windows": 1080,
            "scheduled_interval_seconds": 5.0,
            "window_seconds": 2.0,
            "fully_prospective_three_stack_result": False,
            "equivalence_test_performed": False,
        },
        "execution_ledger": {
            "new_successful_attempts": len(successful),
            "new_failed_attempts_before_admission": len(failed),
            "new_failed_attempts": failed,
            "fixed_edc_reference_successful_attempts": 10,
        },
        "by_stack": summaries,
        "paired_status_minus_control_contrasts_run_clustered_90": paired,
        "cross_stack_checks": {
            "all_fetch_localisation_recall_one": all(summaries[stack]["status_fetch_localisation"]["recall"] == 1.0 for stack in STACKS),
            "maximum_status_presentation_inference_recall": max(summaries[stack]["status_presentation_inference"]["recall"] for stack in STACKS),
            "all_refresh_delays_within_frozen_bound": all(summaries[stack]["freshness"]["delay_seconds"]["all_runs_within_bound"] for stack in STACKS),
            "all_post_refresh_revoked_decisions_correct": all(summaries[stack]["freshness"]["revoked_after_refresh"]["correct"] == summaries[stack]["freshness"]["revoked_after_refresh"]["presentations"] for stack in STACKS),
        },
        "transport_intervention": index["transport_intervention"],
        "observer_input": "continuous TLS packet transcripts without presentation windows or payload decryption",
        "runs": all_rows,
        "inputs": {"signed_plan_index": artifact(index_path), "new_execution_progress": artifact(progress_path)},
        "source_sha256": sha256(Path(__file__)),
        "claim_boundary": (
            "The EDC reference was completed before the paired SpruceID/Procivis plans were frozen; all ten "
            "EDC schedules were retained and reused without outcome selection. This fixed-reference, controlled-"
            "localhost result is descriptive cross-stack robustness evidence, not a fully prospective three-stack "
            "equivalence test, native-product policy, packet-loss or Internet/mobile result, global-observer "
            "protection, or general unlinkability claim."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
