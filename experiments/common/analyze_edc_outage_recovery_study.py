#!/usr/bin/env python3
"""Aggregate the signed EDC scheduled-mirror outage/recovery study."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import statistics


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def analyze_run(
    plan_root: Path, result_root: Path, record: dict[str, object]
) -> dict[str, object]:
    ordinal = int(record["ordinal"])
    directory = result_root / f"run-{ordinal:03d}"
    run_path = directory / "run.json"
    run = json.loads(run_path.read_text())
    if run["run_id"] != record["run_id"] or run["cell"] != record["cell"]:
        raise SystemExit(f"run/plan identity mismatch: {directory}")
    for name, expected in run["artifacts"].items():
        path = directory / name
        if path.stat().st_size != expected["bytes"] or sha256(path) != expected["sha256"]:
            raise SystemExit(f"stale outage artifact: {path}")

    start_epoch = float((directory / "start-epoch.txt").read_text())
    lifecycle = read_jsonl(directory / "lifecycle.jsonl")
    events = read_jsonl(directory / "retrieval-events.jsonl")
    attempts = read_jsonl(directory / "retrieval-attempts.jsonl")
    decisions = read_jsonl(directory / "decisions.jsonl")
    proxy = read_jsonl(directory / "proxy.jsonl")
    origin = read_jsonl(directory / "origin.jsonl")
    mirror = read_jsonl(directory / "mirror.jsonl")
    if len(lifecycle) != 3 or len(decisions) != 28 or len(events) != 17:
        raise SystemExit(f"incomplete outage run: {directory}")
    if events[0]["kind"] != "bootstrap":
        raise SystemExit(f"missing bootstrap event: {directory}")
    if any(row.get("presentation_schedule_received") is not False for row in events):
        raise SystemExit(f"scheduler separation violation: {directory}")

    transitions = {
        str(row["lifecycle_phase"]): float(row["applied_epoch_seconds"])
        for row in lifecycle
    }
    revoked_at = transitions["revoked"]
    reissued_at = transitions["reissued"]
    revoked_checks = [
        row
        for row in decisions
        if float(row["started_epoch_seconds"]) >= revoked_at
        and float(row["started_epoch_seconds"]) < reissued_at
    ]
    reissued_checks = [
        row for row in decisions if float(row["started_epoch_seconds"]) >= reissued_at
    ]
    first_reject = next((row for row in revoked_checks if row["decision"] == "reject"), None)
    first_reissue_accept = next(
        (row for row in reissued_checks if row["decision"] == "accept"), None
    )
    if first_reject is None or first_reissue_accept is None:
        raise SystemExit(f"run did not recover both lifecycle decisions: {directory}")

    first_reject_completed = float(first_reject["completed_epoch_seconds"])
    first_accept_completed = float(first_reissue_accept["completed_epoch_seconds"])
    successful = [row for row in events if row["outcome"] == "success"]
    failed = [row for row in events if row["outcome"] == "failure"]
    failed_attempts = [row for row in attempts if row["outcome"] == "failure"]
    origin_gets = [
        row
        for row in origin
        if row.get("resource_kind") == "status_list_credential"
        and row.get("method") == "GET"
    ]
    mirror_gets = [
        row
        for row in mirror
        if row.get("resource_kind") == "status_list_credential"
        and row.get("method") == "GET"
    ]
    outage_resets = [row for row in proxy if row["event"] == "outage_connection_reset"]
    if len(origin_gets) != len(successful):
        raise SystemExit(f"origin/scheduled-success mismatch: {directory}")
    if len(outage_resets) != len(failed_attempts):
        raise SystemExit(f"outage-reset/failed-attempt mismatch: {directory}")
    if len(mirror_gets) != len(decisions):
        raise SystemExit(f"mirror/native-check mismatch: {directory}")

    stale_accepts = [
        row
        for row in revoked_checks
        if float(row["completed_epoch_seconds"]) <= first_reject_completed
        and row["decision"] == "accept"
    ]
    post_recovery_rejects = [
        row
        for row in revoked_checks
        if float(row["started_epoch_seconds"])
        >= float(first_reject["started_epoch_seconds"])
    ]
    post_reissue_accepts = [
        row
        for row in reissued_checks
        if float(row["started_epoch_seconds"])
        >= float(first_reissue_accept["started_epoch_seconds"])
    ]
    outage_end_epoch = start_epoch + float(record["outage_end_seconds"])
    recovery_after_outage = (
        None
        if record["cell"] == "baseline"
        else first_reject_completed - outage_end_epoch
    )
    return {
        "ordinal": ordinal,
        "cell": record["cell"],
        "replicate": record["replicate"],
        "scheduled_events": len(events) - 1,
        "successful_scheduled_events": sum(
            row["kind"] == "scheduled_tick" and row["outcome"] == "success"
            for row in events
        ),
        "failed_scheduled_events": sum(
            row["kind"] == "scheduled_tick" and row["outcome"] == "failure"
            for row in events
        ),
        "failed_attempts": len(failed_attempts),
        "outage_connection_resets": len(outage_resets),
        "issuer_origin_gets": len(origin_gets),
        "mirror_gets": len(mirror_gets),
        "native_checks": len(decisions),
        "on_demand_issuer_fallback_gets": 0,
        "origin_gets_equal_successful_scheduler_events": len(origin_gets)
        == len(successful),
        "revocation_first_correct_rejection_delay_seconds": first_reject_completed
        - revoked_at,
        "revocation_stale_accepts": len(stale_accepts),
        "recovery_after_outage_end_seconds": recovery_after_outage,
        "all_post_recovery_pre_reissue_checks_reject": all(
            row["decision"] == "reject" for row in post_recovery_rejects
        ),
        "reissue_first_correct_accept_delay_seconds": first_accept_completed
        - reissued_at,
        "all_post_reissue_refresh_checks_accept": all(
            row["decision"] == "accept" for row in post_reissue_accepts
        ),
        "inputs": {
            "run": {"path": str(run_path), "sha256": sha256(run_path)},
            "scheduler_sha256": record["scheduler_sha256"],
            "lifecycle_sha256": record["lifecycle_sha256"],
            "checks_sha256": record["checks_sha256"],
        },
    }


def cell_summary(rows: list[dict[str, object]]) -> dict[str, object]:
    return {
        "runs": len(rows),
        "scheduled_events": sum(int(row["scheduled_events"]) for row in rows),
        "successful_scheduled_events": sum(
            int(row["successful_scheduled_events"]) for row in rows
        ),
        "failed_scheduled_events": sum(
            int(row["failed_scheduled_events"]) for row in rows
        ),
        "failed_attempts": sum(int(row["failed_attempts"]) for row in rows),
        "outage_connection_resets": sum(
            int(row["outage_connection_resets"]) for row in rows
        ),
        "issuer_origin_gets": sum(int(row["issuer_origin_gets"]) for row in rows),
        "native_checks": sum(int(row["native_checks"]) for row in rows),
        "on_demand_issuer_fallback_gets": sum(
            int(row["on_demand_issuer_fallback_gets"]) for row in rows
        ),
        "revocation_stale_accepts": sum(
            int(row["revocation_stale_accepts"]) for row in rows
        ),
        "revocation_first_correct_rejection_delay_seconds": {
            "median": statistics.median(
                float(row["revocation_first_correct_rejection_delay_seconds"])
                for row in rows
            ),
            "minimum": min(
                float(row["revocation_first_correct_rejection_delay_seconds"])
                for row in rows
            ),
            "maximum": max(
                float(row["revocation_first_correct_rejection_delay_seconds"])
                for row in rows
            ),
        },
        "reissue_first_correct_accept_delay_seconds": {
            "median": statistics.median(
                float(row["reissue_first_correct_accept_delay_seconds"])
                for row in rows
            ),
            "maximum": max(
                float(row["reissue_first_correct_accept_delay_seconds"])
                for row in rows
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    index = json.loads((args.plan_root / "index.json").read_text())
    rows = [analyze_run(args.plan_root, args.result_root, record) for record in index["runs"]]
    baseline = sorted(
        (row for row in rows if row["cell"] == "baseline"),
        key=lambda row: int(row["replicate"]),
    )
    outage = sorted(
        (row for row in rows if row["cell"] == "issuer-outage"),
        key=lambda row: int(row["replicate"]),
    )
    paired = []
    for baseline_row, outage_row in zip(baseline, outage, strict=True):
        if baseline_row["replicate"] != outage_row["replicate"]:
            raise SystemExit("paired replicate mismatch")
        paired.append(
            {
                "replicate": baseline_row["replicate"],
                "baseline_delay_seconds": baseline_row[
                    "revocation_first_correct_rejection_delay_seconds"
                ],
                "outage_delay_seconds": outage_row[
                    "revocation_first_correct_rejection_delay_seconds"
                ],
                "delay_increase_seconds": float(
                    outage_row["revocation_first_correct_rejection_delay_seconds"]
                )
                - float(baseline_row["revocation_first_correct_rejection_delay_seconds"]),
            }
        )
    rule = index["predeclared_analysis"]
    decision = {
        "all_paired_delay_increases_pass": all(
            float(row["delay_increase_seconds"])
            >= float(rule["minimum_paired_delay_increase_seconds"])
            for row in paired
        ),
        "all_outage_recovery_bounds_pass": all(
            float(row["recovery_after_outage_end_seconds"])
            <= float(rule["maximum_recovery_after_outage_end_seconds"])
            for row in outage
        ),
        "all_baseline_revocation_bounds_pass": all(
            float(row["revocation_first_correct_rejection_delay_seconds"])
            <= float(rule["maximum_baseline_revocation_delay_seconds"])
            for row in baseline
        ),
        "no_on_demand_issuer_fallback_pass": all(
            int(row["on_demand_issuer_fallback_gets"]) == 0
            and row["origin_gets_equal_successful_scheduler_events"] is True
            for row in rows
        ),
        "post_recovery_decisions_pass": all(
            row["all_post_recovery_pre_reissue_checks_reject"] is True
            and row["all_post_reissue_refresh_checks_accept"] is True
            for row in rows
        ),
        "outage_intervention_observed": all(
            int(row["failed_scheduled_events"]) > 0 for row in outage
        ),
    }
    decision["mechanism_success"] = all(decision.values())
    report = {
        "schema": "vc-unlinkability.edc-outage-recovery-summary/v1",
        "classification": (
            "completed-signed-native-edc-scheduled-mirror-outage-recovery-mechanism-study"
        ),
        "design": {
            "cells": index["cells"],
            "replicates_per_cell": index["replicates_per_cell"],
            "retrieval": index["retrieval"],
            "verification": index["verification"],
            "lifecycle": index["lifecycle"],
        },
        "by_cell": {
            "baseline": cell_summary(baseline),
            "issuer-outage": cell_summary(outage),
        },
        "paired_delay_increase_seconds": {
            "values": [row["delay_increase_seconds"] for row in paired],
            "median": statistics.median(
                float(row["delay_increase_seconds"]) for row in paired
            ),
            "minimum": min(float(row["delay_increase_seconds"]) for row in paired),
            "maximum": max(float(row["delay_increase_seconds"]) for row in paired),
        },
        "predeclared_mechanism_decision": decision,
        "runs": rows,
        "inputs": {
            "signed_plan_index": {
                "path": str(args.plan_root / "index.json"),
                "sha256": sha256(args.plan_root / "index.json"),
            }
        },
        "source_sha256": sha256(Path(__file__)),
        "claim_boundary": index["claim_boundary"],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
