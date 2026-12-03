#!/usr/bin/env python3
"""Apply the frozen continuous TLS rule and compute privacy/freshness outcomes."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit


PACKET = re.compile(
    r"^(?P<t>[0-9]+(?:\.[0-9]+)?) IP (?P<src>\S+) > (?P<dst>\S+):.* length (?P<n>[0-9]+)$"
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def artifact(path: Path) -> dict[str, Any]:
    return {"path": str(path), "sha256": sha256(path), "bytes": path.stat().st_size}


def epoch(value: str | float | int) -> float:
    if isinstance(value, (float, int)):
        return float(value)
    import datetime

    return datetime.datetime.fromisoformat(value).timestamp()


def match(predicted: list[float], actual: list[float], tolerance: float) -> dict[str, Any]:
    candidates = sorted(
        (abs(prediction - truth), p_index, a_index)
        for p_index, prediction in enumerate(predicted)
        for a_index, truth in enumerate(actual)
        if abs(prediction - truth) <= tolerance
    )
    used_p: set[int] = set()
    used_a: set[int] = set()
    errors: list[float] = []
    for difference, p_index, a_index in candidates:
        if p_index in used_p or a_index in used_a:
            continue
        used_p.add(p_index)
        used_a.add(a_index)
        errors.append(difference * 1000)
    matched = len(errors)
    return {
        "predicted_events": len(predicted),
        "actual_events": len(actual),
        "matched_events": matched,
        "false_events": len(predicted) - matched,
        "missed_events": len(actual) - matched,
        "precision": matched / len(predicted) if predicted else None,
        "recall": matched / len(actual) if actual else None,
        "mean_absolute_error_ms": sum(errors) / len(errors) if errors else None,
    }


def wilson(successes: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / denominator
    return [center - margin, center + margin]


def localize(
    transcript: Path,
    port: int,
    interval_start: float,
    interval_end: float,
    threshold: float,
    gap: float,
) -> list[dict[str, Any]]:
    suffix = f".{port}"
    packets: list[tuple[float, int]] = []
    for number, line in enumerate(transcript.read_text().splitlines(), 1):
        parsed = PACKET.match(line)
        if parsed is None:
            raise ValueError(f"malformed packet transcript line {number}: {transcript}")
        timestamp = float(parsed["t"])
        length = int(parsed["n"])
        if parsed["src"].endswith(suffix) and length > 0 and interval_start <= timestamp <= interval_end:
            packets.append((timestamp, length))
    clusters: list[list[tuple[float, int]]] = []
    for packet in packets:
        if not clusters or packet[0] - clusters[-1][-1][0] > gap:
            clusters.append([])
        clusters[-1].append(packet)
    return [
        {
            "timestamp": cluster[0][0],
            "completed_timestamp": cluster[-1][0],
            "server_to_client_encrypted_payload_bytes": sum(length for _, length in cluster),
            "payload_packets": len(cluster),
        }
        for cluster in clusters
        if sum(length for _, length in cluster) >= threshold
    ]


def analyze_run(root: Path, entry: dict[str, Any], rule: dict[str, Any]) -> dict[str, Any]:
    analysis_path = root / entry["analysis"]
    capture_path = root / entry["capture"]
    transcript_path = root / entry["transcript"]
    analysis = json.loads(analysis_path.read_text())
    capture = json.loads(capture_path.read_text())
    if capture["analysis"]["sha256"] != sha256(analysis_path):
        raise ValueError(f"analysis hash mismatch for {entry['id']}")
    if capture["packet_transcript"]["sha256"] != sha256(transcript_path):
        raise ValueError(f"transcript hash mismatch for {entry['id']}")
    origin_path = analysis_path.parent / capture["origin_view"]["path"]
    if capture["origin_view"]["sha256"] != sha256(origin_path):
        raise ValueError(f"origin hash mismatch for {entry['id']}")
    origin = [
        json.loads(line)
        for line in origin_path.read_text().splitlines()
        if line.strip() and json.loads(line).get("resource_kind") == "status_list_credential"
    ]
    windows = analysis["windows"]
    if entry["implementation"] == "spruceid":
        interval_start = min(epoch(row["window_started_at"]) for row in windows)
        interval_end = max(epoch(row["window_ended_at"]) for row in windows)
        presentations = [
            epoch(row["action_started_at"])
            for row in windows
            if row["condition"] == "presentation_status"
        ]
        revoked_correct = sum(
            row["decision"] == "revoked"
            for row in windows
            if row["condition"] == "presentation_status" and row["lifecycle_phase"] == "revoked"
        )
    else:
        interval_start = min(float(row["window_start_epoch"]) for row in windows)
        interval_end = max(float(row["window_end_epoch"]) for row in windows)
        presentations = [
            float(row["action_started_epoch"])
            for row in windows
            if row["condition"] == "presentation_status"
        ]
        revoked_correct = sum(
            row["freshness_correct"] is True
            for row in windows
            if row["condition"] == "presentation_status" and row["lifecycle_phase"] == "revoked"
        )
    fetches = [epoch(row["observed_at"]) for row in origin]
    port = urlsplit(analysis["status_url"]).port or 443
    events = localize(
        transcript_path,
        port,
        interval_start,
        interval_end,
        float(rule["server_to_client_byte_threshold"]),
        float(rule["maximum_interpacket_cluster_gap_ms"]) / 1000,
    )
    predicted = [row["timestamp"] for row in events]
    tolerance = float(rule["evaluation_match_tolerance_ms"]) / 1000
    status_presentations = len(presentations)
    revoked_total = sum(
        row["condition"] == "presentation_status" and row["lifecycle_phase"] == "revoked"
        for row in windows
    )
    return {
        "id": entry["id"],
        "implementation": entry["implementation"],
        "policy": analysis["policy"],
        "status_presentations": status_presentations,
        "actual_status_fetches": len(fetches),
        "fetch_exposure_rate": len(fetches) / status_presentations,
        "fetch_exposure_wilson_95": wilson(len(fetches), status_presentations),
        "revoked_decisions_correct": revoked_correct,
        "revoked_presentations": revoked_total,
        "revocation_correctness_rate": revoked_correct / revoked_total,
        "revocation_correctness_wilson_95": wilson(revoked_correct, revoked_total),
        "predicted_events": events,
        "presentation_localisation": match(predicted, presentations, tolerance),
        "fetch_localisation": match(predicted, fetches, tolerance),
        "inputs": {
            "analysis": artifact(analysis_path),
            "capture": artifact(capture_path),
            "transcript": artifact(transcript_path),
            "origin": artifact(origin_path),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--study-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.study_manifest.read_text())
    root = args.study_manifest.parent
    rule = manifest["localisation_rule"]
    if rule["trial_windows_available_to_localiser"]:
        raise SystemExit("cross-stack localiser must not receive trial windows")
    runs = [analyze_run(root, entry, rule) for entry in manifest["runs"]]
    pooled: dict[str, dict[str, int]] = {}
    for run in runs:
        group = pooled.setdefault(
            run["implementation"],
            {
                "presentations": 0,
                "fetches": 0,
                "revoked": 0,
                "revoked_correct": 0,
                "predicted_events": 0,
                "presentation_matches": 0,
                "fetch_matches": 0,
            },
        )
        group["presentations"] += run["status_presentations"]
        group["fetches"] += run["actual_status_fetches"]
        group["revoked"] += run["revoked_presentations"]
        group["revoked_correct"] += run["revoked_decisions_correct"]
        group["predicted_events"] += run["presentation_localisation"]["predicted_events"]
        group["presentation_matches"] += run["presentation_localisation"]["matched_events"]
        group["fetch_matches"] += run["fetch_localisation"]["matched_events"]
    result = {
        "schema": "vc-unlinkability.cross-stack-privacy-freshness-pilot/v1",
        "classification": "signed-controlled-cross-stack-pilot-result",
        "observer_input": "continuous packet transcripts without trial windows or ground-truth labels",
        "payload_decryption_performed": False,
        "localisation_rule": rule,
        "runs": runs,
        "pooled": {
            implementation: {
                **counts,
                "fetch_exposure_rate": counts["fetches"] / counts["presentations"],
                "fetch_exposure_wilson_95": wilson(counts["fetches"], counts["presentations"]),
                "revocation_correctness_rate": counts["revoked_correct"] / counts["revoked"],
                "revocation_correctness_wilson_95": wilson(counts["revoked_correct"], counts["revoked"]),
                "presentation_localisation_recall": counts["presentation_matches"] / counts["presentations"],
                "presentation_localisation_precision": counts["presentation_matches"] / counts["predicted_events"],
                "fetch_localisation_recall": counts["fetch_matches"] / counts["fetches"],
                "fetch_localisation_precision": counts["fetch_matches"] / counts["predicted_events"],
            }
            for implementation, counts in pooled.items()
        },
        "source_sha256": sha256(Path(__file__)),
        "study_manifest": artifact(args.study_manifest),
        "claim_boundary": (
            "Signed matched controlled pilots on pinned SpruceID library composition and Procivis integration-server paths, "
            "private-CA localhost TLS, one or more declared seeds, and a previously frozen EDC-derived continuous rule. "
            "This is not a deployed-network or product-default population estimate."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
