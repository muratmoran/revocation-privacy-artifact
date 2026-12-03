#!/usr/bin/env python3
"""Join Procivis scheduled-mirror views only in the analysis tier."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any


PREFIX = "VC_UNLINKABILITY_SIGNED_WINDOW="


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def event_epoch(row: dict[str, Any]) -> float:
    return datetime.datetime.fromisoformat(row["observed_at"]).timestamp()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-log", type=Path, required=True)
    parser.add_argument("--plan-manifest", type=Path, required=True)
    parser.add_argument("--upstream-origin-log", type=Path, required=True)
    parser.add_argument("--mirror-origin-log", type=Path, required=True)
    parser.add_argument("--origin-output", type=Path, required=True)
    parser.add_argument("--mirror-output", type=Path, required=True)
    parser.add_argument("--lifecycle-log", type=Path, required=True)
    parser.add_argument("--scheduler-log", type=Path, required=True)
    parser.add_argument("--overlay", type=Path, required=True)
    parser.add_argument("--integration-patch", type=Path, required=True)
    parser.add_argument("--scheduled-patch", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    project = args.runner.resolve().parents[4]
    subprocess.run(
        ["python3", str(project / "experiments/common/check_pilot_run.py"), "--manifest", str(args.plan_manifest)],
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(args.plan_manifest.read_text())
    if manifest["implementation"] != "procivis" or manifest["policy"] != "scheduled":
        raise SystemExit("plan is not a signed Procivis scheduled policy")
    plan_dir = args.plan_manifest.parent
    ground_truth = read_jsonl(plan_dir / manifest["artifacts"]["ground_truth"]["path"])
    markers = [
        json.loads(line[len(PREFIX):])
        for line in args.test_log.read_text().splitlines()
        if line.startswith(PREFIX)
    ]
    if len(markers) != len(ground_truth):
        raise SystemExit(f"expected {len(ground_truth)} window markers, got {len(markers)}")
    for expected, observed in zip(ground_truth, markers):
        for key in ("window", "window_id", "condition", "lifecycle_phase"):
            if expected[key] != observed[key]:
                raise SystemExit(f"window marker mismatch for {key}")

    upstream_bytes = args.upstream_origin_log.read_bytes()
    mirror_bytes = args.mirror_origin_log.read_bytes()
    forbidden = [manifest["run_id"], ground_truth[0]["separation_canary"]]
    forbidden += [row["window_id"] for row in ground_truth]
    if any(value.encode() in upstream_bytes or value.encode() in mirror_bytes for value in forbidden):
        raise SystemExit("ground-truth identifier leaked into an origin view")
    args.origin_output.parent.mkdir(parents=True, exist_ok=True)
    args.origin_output.write_bytes(upstream_bytes)
    args.mirror_output.write_bytes(mirror_bytes)
    upstream = [row for row in read_jsonl(args.upstream_origin_log) if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"]
    mirror = [row for row in read_jsonl(args.mirror_origin_log) if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"]
    upstream_epochs = [event_epoch(row) for row in upstream]
    mirror_epochs = [event_epoch(row) for row in mirror]
    for marker in markers:
        start = float(marker["window_start_epoch"])
        end = float(marker["window_end_epoch"])
        marker["origin_gets"] = sum(start <= timestamp <= end for timestamp in upstream_epochs)
        marker["mirror_gets"] = sum(start <= timestamp <= end for timestamp in mirror_epochs)
        if marker["condition"] == "presentation_status":
            marker["freshness_expected_decision"] = "reject" if marker["lifecycle_phase"] == "revoked" else "accept"
            marker["freshness_correct"] = marker["decision"] == marker["freshness_expected_decision"]
        else:
            marker["freshness_expected_decision"] = None
            marker["freshness_correct"] = None

    scheduler = read_jsonl(args.scheduler_log)
    lifecycle = read_jsonl(args.lifecycle_log)
    if len(scheduler) != int(manifest["design"]["expected_scheduler_ticks"]) + 1:
        raise SystemExit("scheduled retrieval log is incomplete")
    if any(row["presentation_schedule_received"] or row["lifecycle_schedule_received"] for row in scheduler):
        raise SystemExit("scheduler separation failed")
    if len(lifecycle) != 3 or any(row["presentation_schedule_received"] for row in lifecycle):
        raise SystemExit("lifecycle controller separation failed")
    status = [row for row in markers if row["condition"] == "presentation_status"]
    controls = [row for row in markers if row["condition"] != "presentation_status"]
    if sum(row["mirror_gets"] for row in controls) != 0:
        raise SystemExit("Procivis no-status/null controls unexpectedly reached the mirror")
    if sum(row["mirror_gets"] for row in status) == 0:
        raise SystemExit("Procivis status presentations never reached the native mirror path")

    report = {
        "schema": "vc-unlinkability.procivis-signed-scheduled-pilot/v1",
        "classification": "signed-controlled-scheduled-mirror-policy-pilot-analysis",
        "implementation": "procivis-one-core",
        "upstream_commit": "39b5ea6da7fad0c36b3724e04eaa40009c9b7492",
        "run_id": manifest["run_id"],
        "policy": "scheduled",
        "scheduled_interval_seconds": manifest["design"]["scheduled_interval_seconds"],
        "configured_mirror_cache_refresh_after_seconds": 0,
        "result": "completed",
        "signed_plan_manifest_sha256": sha256(args.plan_manifest),
        "plan_signature_valid": True,
        "scheduler_received_presentation_schedule": False,
        "scheduler_received_lifecycle_schedule": False,
        "lifecycle_controller_received_presentation_schedule": False,
        "issuer_origin_received_ground_truth": False,
        "mirror_received_ground_truth": False,
        "tls_observer_received_ground_truth": False,
        "issuer_path_tls": True,
        "mirror_path_tls": False,
        "passive_tls_capture": True,
        "native_procivis_verifier_modified": False,
        "counts": {condition: sum(row["condition"] == condition for row in markers) for condition in ("presentation_status", "presentation_no_status", "null")},
        "scheduled_fetches": len(upstream),
        "scheduled_ticks": len(scheduler) - 1,
        "bootstrap_fetches": 1,
        "mirror_status_fetches": len(mirror),
        "status_decisions_by_lifecycle": {phase: [row["decision"] for row in status if row["lifecycle_phase"] == phase] for phase in ("valid", "revoked", "reissued")},
        "freshness_correct_by_lifecycle": {phase: sum(row["freshness_correct"] is True for row in status if row["lifecycle_phase"] == phase) for phase in ("valid", "revoked", "reissued")},
        "stale_status_decisions": sum(row["freshness_correct"] is False for row in status),
        "origin_gets_in_status_windows": sum(row["origin_gets"] for row in status),
        "origin_gets_in_control_windows": sum(row["origin_gets"] for row in controls),
        "mirror_gets_in_status_windows": sum(row["mirror_gets"] for row in status),
        "mirror_gets_in_control_windows": sum(row["mirror_gets"] for row in controls),
        "origin_view_sha256": hashlib.sha256(upstream_bytes).hexdigest(),
        "mirror_view_sha256": hashlib.sha256(mirror_bytes).hexdigest(),
        "scheduler_log": scheduler,
        "lifecycle_controller": lifecycle,
        "source_sha256": {
            "analyzer": sha256(Path(__file__)),
            "presentation_control": sha256(args.overlay),
            "integration_patch": sha256(args.integration_patch),
            "scheduled_patch": sha256(args.scheduled_patch),
            "runner": sha256(args.runner),
            "scheduler": sha256(project / "experiments/common/run_scheduled_retriever_application_jwt.py"),
            "lifecycle_controller": sha256(project / "experiments/common/run_lifecycle_controller.py"),
            "controlled_origin": sha256(project / "experiments/common/status_origin.py"),
        },
        "claim_boundary": (
            "Signed controlled verifier-owned mirror intervention around the unchanged native Procivis OID4VP "
            "final-response and Bitstring loader path. Only the independent scheduler contacts the issuer TLS "
            "origin; the presentation path contacts a localhost mirror configured with zero-second refresh. "
            "This is not native Procivis scheduled-product behavior, deployed provisioning, a deployed privacy "
            "proxy, protection against a global observer of verifier-local traffic, or a confirmatory result."
        ),
        "windows": markers,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
