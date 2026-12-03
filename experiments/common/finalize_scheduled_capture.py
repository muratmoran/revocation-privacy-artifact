#!/usr/bin/env python3
"""Hash separated artifacts for a signed scheduled-policy capture."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path


def artifact(path: Path) -> dict[str, object]:
    return {"path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--implementation", choices=("spruceid", "edc", "procivis"), required=True)
    parser.add_argument("--analysis", type=Path, required=True)
    parser.add_argument("--origin", type=Path, required=True)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--transcript", type=Path, required=True)
    parser.add_argument("--tls-view", type=Path, required=True)
    parser.add_argument("--plan-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths = (args.analysis, args.origin, args.pcap, args.transcript, args.tls_view, args.plan_manifest)
    for path in paths:
        if not path.is_file():
            raise SystemExit(f"missing capture artifact: {path}")
    packet_count = sum(bool(line.strip()) for line in args.transcript.read_text().splitlines())
    tls_event_count = sum(bool(line.strip()) for line in args.tls_view.read_text().splitlines())
    if args.pcap.stat().st_size <= 24 or packet_count == 0 or tls_event_count != packet_count:
        raise SystemExit("passive TLS capture is empty or internally inconsistent")
    report = {
        "schema": "vc-unlinkability.scheduled-policy-capture/v1",
        "classification": "signed-controlled-scheduled-policy-pilot-capture",
        "implementation": args.implementation,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "payload_decryption_performed": False,
        "ground_truth_available_to_packet_observer": False,
        "captured_packet_count": packet_count,
        "analysis": artifact(args.analysis),
        "origin_view": artifact(args.origin),
        "pcap": artifact(args.pcap),
        "packet_transcript": artifact(args.transcript),
        "tls_only_view": artifact(args.tls_view),
        "signed_plan_manifest": artifact(args.plan_manifest),
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
