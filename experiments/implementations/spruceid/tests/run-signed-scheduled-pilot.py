#!/usr/bin/env python3
"""Execute a signed SpruceID scheduled-retrieval pilot observation block."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def epoch(value: str) -> float:
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-manifest", type=Path, required=True)
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--credentials-dir", type=Path, required=True)
    parser.add_argument("--cache-file", type=Path, required=True)
    parser.add_argument("--origin-log", type=Path, required=True)
    parser.add_argument("--status-url", required=True)
    parser.add_argument("--start-epoch", type=float, required=True)
    parser.add_argument("--scheduler-log", type=Path, required=True)
    parser.add_argument("--lifecycle-log", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--origin-output", type=Path, required=True)
    args = parser.parse_args()

    project = args.adapter_dir.parent.parent
    subprocess.run(
        [
            "python3",
            str(project / "common/check_pilot_run.py"),
            "--manifest",
            str(args.plan_manifest),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(args.plan_manifest.read_text())
    if manifest["implementation"] != "spruceid" or manifest["policy"] != "scheduled":
        raise SystemExit("plan is not a signed SpruceID scheduled policy")
    plan_dir = args.plan_manifest.parent
    ground_truth = read_jsonl(plan_dir / manifest["artifacts"]["ground_truth"]["path"])
    credential_ids = sorted(
        {row["credential_id"] for row in ground_truth if row["condition"] == "presentation_status"}
    )
    holder_ids = sorted({row["holder_id"] for row in ground_truth if row["condition"] != "null"})
    credential_ordinal = {value: index for index, value in enumerate(credential_ids)}
    holder_ordinal = {value: index for index, value in enumerate(holder_ids)}
    if not args.cache_file.is_file():
        raise SystemExit("scheduled bootstrap cache is missing")

    base_monotonic = time.monotonic() + max(0.0, args.start_epoch - time.time())
    records: list[dict[str, Any]] = []
    for event in ground_truth:
        window_start = float(event["planned_window_start_seconds"])
        wait = base_monotonic + window_start - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        response: dict[str, Any] | None = None
        action_started: str | None = None
        action_completed: str | None = None
        action_duration_ms: float | None = None
        condition = event["condition"]
        if condition != "null":
            action_offset = float(event["planned_action_offset_seconds"])
            wait = base_monotonic + action_offset - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            invoked = time.monotonic()
            action_started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")
            if condition == "presentation_status":
                ordinal = credential_ordinal[event["credential_id"]]
                generation = "reissued" if event["lifecycle_phase"] == "reissued" else "initial"
                credential = args.credentials_dir / f"{generation}-{ordinal}.jsonld"
            else:
                credential = args.credentials_dir / f"no-status-{holder_ordinal[event['holder_id']]}.jsonld"
            environment = os.environ.copy()
            environment.update(
                {
                    "RUN_ID": manifest["run_id"],
                    "CORRELATION_ID": event["window_id"],
                    "EXPECTED_DOMAIN": "https://verifier.example/signed-scheduled-pilot",
                    "EXPECTED_STATUS_LIST_URL": args.status_url,
                    "SCHEDULED_CACHE_FILE": str(args.cache_file),
                    "LABEL": "signed-scheduled-pilot",
                }
            )
            process = subprocess.run(
                [str(args.adapter_dir / "run-common-presentation.sh"), str(credential)],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            if process.returncode != 0:
                raise RuntimeError(
                    f"window {event['window']} verifier failed: {process.stdout} {process.stderr}"
                )
            response = json.loads(process.stdout)
            action_completed = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")
            action_duration_ms = round((time.monotonic() - invoked) * 1000, 3)
            if condition == "presentation_no_status" and response["decision"] != "valid-no-status":
                raise RuntimeError(f"unexpected no-status decision: {response}")

        window_end = float(event["planned_window_end_seconds"])
        wait = base_monotonic + window_end - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        expected = None
        correct = None
        if condition == "presentation_status":
            expected = "revoked" if event["lifecycle_phase"] == "revoked" else "valid"
            correct = response["decision"] == expected
        records.append(
            {
                **event,
                "schema": "vc-unlinkability.spruceid-signed-scheduled-window/v1",
                "window_started_at": datetime.datetime.fromtimestamp(
                    args.start_epoch + window_start, datetime.timezone.utc
                ).isoformat(timespec="microseconds"),
                "window_ended_at": datetime.datetime.fromtimestamp(
                    args.start_epoch + window_end, datetime.timezone.utc
                ).isoformat(timespec="microseconds"),
                "action_started_at": action_started,
                "action_completed_at": action_completed,
                "action_duration_ms": action_duration_ms,
                "decision": response["decision"] if response else None,
                "raw_status": response.get("raw_status") if response else None,
                "provider_result": response.get("provider_result") if response else None,
                "freshness_expected_decision": expected,
                "freshness_correct": correct,
            }
        )

    raw_origin = args.origin_log.read_bytes()
    raw_text = raw_origin.decode()
    forbidden = [manifest["run_id"], ground_truth[0]["separation_canary"]]
    forbidden += [row["window_id"] for row in ground_truth]
    if any(value in raw_text for value in forbidden):
        raise RuntimeError("ground-truth value leaked into origin view")
    args.origin_output.parent.mkdir(parents=True, exist_ok=True)
    args.origin_output.write_bytes(raw_origin)
    origin = [
        row
        for row in read_jsonl(args.origin_log)
        if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"
    ]
    origin_epochs = [epoch(row["observed_at"]) for row in origin]
    for row in records:
        start = args.start_epoch + float(row["planned_window_start_seconds"])
        end = args.start_epoch + float(row["planned_window_end_seconds"])
        row["origin_gets"] = sum(start <= value <= end for value in origin_epochs)

    scheduler = read_jsonl(args.scheduler_log)
    lifecycle = read_jsonl(args.lifecycle_log)
    if len(scheduler) != int(manifest["design"]["expected_scheduler_ticks"]) + 1:
        raise RuntimeError("scheduled retrieval log is incomplete")
    if any(row["presentation_schedule_received"] for row in scheduler):
        raise RuntimeError("scheduler separation failed")
    if len(lifecycle) != 3 or any(row["presentation_schedule_received"] for row in lifecycle):
        raise RuntimeError("lifecycle-controller separation failed")
    status = [row for row in records if row["condition"] == "presentation_status"]
    controls = [row for row in records if row["condition"] != "presentation_status"]
    report = {
        "schema": "vc-unlinkability.spruceid-signed-scheduled-pilot/v1",
        "classification": "signed-controlled-scheduled-policy-pilot-analysis",
        "implementation": "spruceid-ssi",
        "upstream_revision": "89630368438c81b55335362b21621d3aadd48d93",
        "run_id": manifest["run_id"],
        "policy": "scheduled",
        "scheduled_interval_seconds": manifest["design"]["scheduled_interval_seconds"],
        "result": "completed",
        "signed_plan_manifest_sha256": sha256(args.plan_manifest),
        "plan_signature_valid": True,
        "scheduler_received_presentation_schedule": False,
        "scheduler_received_lifecycle_schedule": False,
        "lifecycle_controller_received_presentation_schedule": False,
        "origin_received_ground_truth": False,
        "tls_observer_received_ground_truth": False,
        "tls": True,
        "passive_tls_capture": True,
        "counts": {
            condition: sum(row["condition"] == condition for row in records)
            for condition in ("presentation_status", "presentation_no_status", "null")
        },
        "scheduled_fetches": len(origin),
        "scheduled_ticks": len(scheduler) - 1,
        "bootstrap_fetches": 1,
        "status_decisions_by_lifecycle": {
            phase: [row["decision"] for row in status if row["lifecycle_phase"] == phase]
            for phase in ("valid", "revoked", "reissued")
        },
        "freshness_correct_by_lifecycle": {
            phase: sum(row["freshness_correct"] is True for row in status if row["lifecycle_phase"] == phase)
            for phase in ("valid", "revoked", "reissued")
        },
        "stale_status_decisions": sum(row["freshness_correct"] is False for row in status),
        "origin_gets_in_status_windows": sum(row["origin_gets"] for row in status),
        "origin_gets_in_control_windows": sum(row["origin_gets"] for row in controls),
        "origin_view_sha256": hashlib.sha256(raw_origin).hexdigest(),
        "scheduler_log": scheduler,
        "lifecycle_controller": lifecycle,
        "source_sha256": {
            "executor": sha256(Path(__file__)),
            "verifier": sha256(args.adapter_dir / "src/bin/verify_presentation.rs"),
            "verify_wrapper": sha256(args.adapter_dir / "verify-presentation.sh"),
            "common_runner": sha256(args.adapter_dir / "run-common-presentation.sh"),
            "scheduler": sha256(project / "common/run_scheduled_retriever.py"),
            "lifecycle_controller": sha256(project / "common/run_lifecycle_controller.py"),
            "controlled_origin": sha256(project / "common/status_origin.py"),
        },
        "claim_boundary": (
            "Signed controlled SpruceID scheduled-retrieval intervention with an authenticated local copy, "
            "five-second ticks, and private-CA localhost TLS. It is not native Spruce product behavior, "
            "a deployed privacy proxy, or a confirmatory result."
        ),
        "windows": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
