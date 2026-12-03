#!/usr/bin/env python3
"""Analyze matched SpruceID and EDC scheduled-policy pilot captures."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import statistics
import sys
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.analyze_cross_stack_pilot import artifact, epoch, localize, match, sha256, wilson


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def window_start_epoch(row: dict[str, Any]) -> float:
    return float(row["window_start_epoch"]) if "window_start_epoch" in row else epoch(row["window_started_at"])


def window_end_epoch(row: dict[str, Any]) -> float:
    return float(row["window_end_epoch"]) if "window_end_epoch" in row else epoch(row["window_ended_at"])


def action_start_epoch(row: dict[str, Any]) -> float:
    return float(row["action_started_epoch"]) if "action_started_epoch" in row else epoch(row["action_started_at"])


def expected_sources(project: Path, implementation: str) -> dict[str, Path]:
    if implementation == "spruceid":
        return {
            "executor": project / "experiments/implementations/spruceid/tests/run-signed-scheduled-pilot.py",
            "verifier": project / "experiments/implementations/spruceid/src/bin/verify_presentation.rs",
            "verify_wrapper": project / "experiments/implementations/spruceid/verify-presentation.sh",
            "common_runner": project / "experiments/implementations/spruceid/run-common-presentation.sh",
            "scheduler": project / "experiments/common/run_scheduled_retriever.py",
            "lifecycle_controller": project / "experiments/common/run_lifecycle_controller.py",
            "controlled_origin": project / "experiments/common/status_origin.py",
        }
    if implementation == "edc":
        return {
            "executor": project / "experiments/implementations/edc/tests/run-signed-scheduled-pilot.py",
            "pilot_shell": project / "experiments/implementations/edc/tests/run-signed-scheduled-pilot.sh",
            "fixture_generator": project / "experiments/implementations/edc/tests/make-scheduled-fixtures.py",
            "admission_adapter": project / "experiments/implementations/edc/runner/src/main/java/org/vcunlinkability/edc/AdmissionAdapter.java",
            "scheduler": project / "experiments/common/run_scheduled_retriever_jwt.py",
            "lifecycle_controller": project / "experiments/common/run_lifecycle_controller.py",
            "controlled_origin": project / "experiments/common/status_origin.py",
        }
    if implementation == "procivis":
        return {
            "analyzer": project / "experiments/implementations/procivis/tests/analyze-signed-scheduled-pilot.py",
            "presentation_control": project / "experiments/implementations/procivis/source-overlay/apps/core-server/tests/procivis_presentation_control.rs",
            "integration_patch": project / "experiments/implementations/procivis/source-overlay/integration-tests.patch",
            "scheduled_patch": project / "experiments/implementations/procivis/source-overlay/scheduled-cache-interval.patch",
            "runner": project / "experiments/implementations/procivis/tests/run-signed-scheduled-pilot.sh",
            "scheduler": project / "experiments/common/run_scheduled_retriever_application_jwt.py",
            "lifecycle_controller": project / "experiments/common/run_lifecycle_controller.py",
            "controlled_origin": project / "experiments/common/status_origin.py",
        }
    raise ValueError(f"unsupported scheduled implementation: {implementation}")


def analyze_run(root: Path, entry: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    analysis_path = root / entry["analysis"]
    capture_path = root / entry["capture"]
    transcript_path = root / entry["transcript"]
    analysis = json.loads(analysis_path.read_text())
    project = Path(__file__).resolve().parents[2]
    for name, path in expected_sources(project, entry["implementation"]).items():
        if analysis["source_sha256"][name] != sha256(path):
            raise ValueError(f"source hash mismatch for {entry['id']}: {name}")
    capture = json.loads(capture_path.read_text())
    if capture["implementation"] != entry["implementation"]:
        raise ValueError(f"capture implementation mismatch for {entry['id']}")
    if capture["analysis"]["sha256"] != sha256(analysis_path):
        raise ValueError(f"analysis hash mismatch for {entry['id']}")
    if capture["packet_transcript"]["sha256"] != sha256(transcript_path):
        raise ValueError(f"transcript hash mismatch for {entry['id']}")
    origin_path = analysis_path.parent / capture["origin_view"]["path"]
    if capture["origin_view"]["sha256"] != sha256(origin_path):
        raise ValueError(f"origin hash mismatch for {entry['id']}")
    origin = [json.loads(line) for line in origin_path.read_text().splitlines() if line.strip()]
    origin = [row for row in origin if row.get("resource_kind") == "status_list_credential"]
    windows = analysis["windows"]
    interval_start = min(window_start_epoch(row) for row in windows)
    interval_end = max(window_end_epoch(row) for row in windows)
    in_block = [epoch(row["observed_at"]) for row in origin if interval_start <= epoch(row["observed_at"]) <= interval_end]
    presentations = [action_start_epoch(row) for row in windows if row["condition"] == "presentation_status"]
    events = localize(
        transcript_path,
        int(entry["origin_port"]),
        interval_start,
        interval_end,
        float(rule["server_to_client_byte_threshold"]),
        float(rule["maximum_interpacket_cluster_gap_ms"]) / 1000,
    )
    predicted = [row["timestamp"] for row in events]
    tolerance = float(rule["evaluation_match_tolerance_ms"]) / 1000
    status = [row for row in windows if row["condition"] == "presentation_status"]
    controls = [row for row in windows if row["condition"] != "presentation_status"]
    revoked = [row for row in status if row["lifecycle_phase"] == "revoked"]
    transition = next(row["applied_epoch_seconds"] for row in analysis["lifecycle_controller"] if row["lifecycle_phase"] == "revoked")
    refresh = min(row["completed_epoch_seconds"] for row in analysis["scheduler_log"] if row["kind"] == "scheduled_tick" and row["completed_epoch_seconds"] >= transition)
    inputs = {
        "analysis": artifact(analysis_path),
        "capture": artifact(capture_path),
        "transcript": artifact(transcript_path),
        "origin": artifact(origin_path),
    }
    mirror_fetches = None
    if entry["implementation"] in {"edc", "procivis"}:
        mirror_path = analysis_path.parent / "mirror.jsonl"
        if sha256(mirror_path) != analysis["mirror_view_sha256"]:
            raise ValueError(f"mirror hash mismatch for {entry['id']}")
        inputs["mirror"] = artifact(mirror_path)
        mirror_fetches = analysis["mirror_status_fetches"]
        if mirror_fetches != len(status):
            raise ValueError(f"native mirror fetch count mismatch for {entry['id']}")
    latencies = [row["action_duration_ms"] for row in status]
    return {
        "id": entry["id"],
        "implementation": entry["implementation"],
        "run_id": analysis["run_id"],
        "status_windows": len(status),
        "status_windows_with_fetch": sum(row["origin_gets"] > 0 for row in status),
        "control_windows": len(controls),
        "control_windows_with_fetch": sum(row["origin_gets"] > 0 for row in controls),
        "scheduled_fetches_total": len(origin),
        "scheduled_fetches_in_observation_block": len(in_block),
        "bootstrap_fetches": analysis["bootstrap_fetches"],
        "native_mirror_fetches": mirror_fetches,
        "revoked_presentations": len(revoked),
        "revoked_correct": sum(row["freshness_correct"] is True for row in revoked),
        "stale_revoked_acceptances": sum(row["freshness_correct"] is False for row in revoked),
        "revocation_refresh_delay_seconds": refresh - transition,
        "presentation_latency_ms": {"median": statistics.median(latencies), "p95": percentile(latencies, 0.95)},
        "response_body_bytes": sum(int(row["representation_bytes"]) for row in origin),
        "predicted_events": events,
        "fetch_localisation": match(predicted, in_block, tolerance),
        "presentation_localisation": match(predicted, presentations, tolerance),
        "inputs": inputs,
    }


def summarize(runs: list[dict[str, Any]], analyses: list[dict[str, Any]]) -> dict[str, Any]:
    status_total = sum(row["status_windows"] for row in runs)
    status_exposed = sum(row["status_windows_with_fetch"] for row in runs)
    control_total = sum(row["control_windows"] for row in runs)
    control_exposed = sum(row["control_windows_with_fetch"] for row in runs)
    sw = wilson(status_exposed, status_total)
    cw = wilson(control_exposed, control_total)
    fetches = sum(row["scheduled_fetches_in_observation_block"] for row in runs)
    predicted = sum(row["fetch_localisation"]["predicted_events"] for row in runs)
    fetch_matches = sum(row["fetch_localisation"]["matched_events"] for row in runs)
    presentation_matches = sum(row["presentation_localisation"]["matched_events"] for row in runs)
    revoked = sum(row["revoked_presentations"] for row in runs)
    revoked_correct = sum(row["revoked_correct"] for row in runs)
    latencies = [window["action_duration_ms"] for analysis in analyses for window in analysis["windows"] if window["condition"] == "presentation_status"]
    return {
        "status_windows": status_total,
        "status_windows_with_fetch": status_exposed,
        "status_window_fetch_probability": status_exposed / status_total,
        "status_window_fetch_wilson_95": sw,
        "control_windows": control_total,
        "control_windows_with_fetch": control_exposed,
        "control_window_fetch_probability": control_exposed / control_total,
        "control_window_fetch_wilson_95": cw,
        "window_exposure_risk_difference": status_exposed / status_total - control_exposed / control_total,
        "window_exposure_risk_difference_newcombe_95": [sw[0] - cw[1], sw[1] - cw[0]],
        "scheduled_fetches_in_observation_blocks": fetches,
        "bootstrap_fetches": sum(row["bootstrap_fetches"] for row in runs),
        "fetch_localisation_precision": fetch_matches / predicted,
        "fetch_localisation_recall": fetch_matches / fetches,
        "presentation_localisation_precision": presentation_matches / predicted,
        "presentation_localisation_recall": presentation_matches / status_total,
        "revoked_presentations": revoked,
        "revoked_correct": revoked_correct,
        "revocation_correctness_rate": revoked_correct / revoked,
        "revocation_correctness_wilson_95": wilson(revoked_correct, revoked),
        "stale_revoked_acceptances": revoked - revoked_correct,
        "revocation_refresh_delay_seconds_range": [min(row["revocation_refresh_delay_seconds"] for row in runs), max(row["revocation_refresh_delay_seconds"] for row in runs)],
        "response_body_bytes": sum(row["response_body_bytes"] for row in runs),
        "presentation_latency_ms": {"median": statistics.median(latencies), "p95": percentile(latencies, 0.95)},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--study-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.study_manifest.read_text())
    rule = manifest["localisation_rule"]
    if rule["trial_windows_available_to_localiser"]:
        raise SystemExit("scheduled localiser must not receive trial windows")
    root = args.study_manifest.parent
    runs = [analyze_run(root, entry, rule) for entry in manifest["runs"]]
    analyses = [json.loads((root / entry["analysis"]).read_text()) for entry in manifest["runs"]]
    by_stack = {}
    for implementation in ("spruceid", "edc", "procivis"):
        indices = [index for index, entry in enumerate(manifest["runs"]) if entry["implementation"] == implementation]
        by_stack[implementation] = summarize([runs[index] for index in indices], [analyses[index] for index in indices])
    result = {
        "schema": "vc-unlinkability.cross-stack-scheduled-privacy-freshness-pilot/v1",
        "classification": "signed-replicated-controlled-three-stack-scheduled-policy-result",
        "policy": "presentation-independent-scheduled-authenticated-verifier-local-copy",
        "scheduled_interval_seconds": 5.0,
        "runs": runs,
        "by_stack": by_stack,
        "pooled": summarize(runs, analyses),
        "observer_input": "continuous issuer-path TLS packet transcripts without presentation windows",
        "payload_decryption_performed": False,
        "localisation_rule": rule,
        "study_manifest": artifact(args.study_manifest),
        "source_sha256": {
            "analyzer": sha256(Path(__file__)),
            "analysis_primitives": sha256(Path(__file__).with_name("analyze_cross_stack_pilot.py")),
        },
        "claim_boundary": (
            "Three signed matched seeds on each of three experimental integrations: a SpruceID scheduled-file "
            "provider plus unchanged EDC and Procivis native verifiers behind verifier-owned mirrors. Five-second "
            "accelerated interval, localhost transport, no cover traffic or impairment. This is cross-stack pilot replication, "
            "not native product behavior, deployment evidence, a global-observer claim, equivalence proof, or a population estimate."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
