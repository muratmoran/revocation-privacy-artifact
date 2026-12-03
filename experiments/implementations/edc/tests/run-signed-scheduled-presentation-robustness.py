#!/usr/bin/env python3
"""Run the frozen EDC presentation executor and annotate the robustness cell.

The base executor is intentionally left byte-for-byte unchanged because earlier
evidence binds its source hash.  This wrapper records both that reused executor
and the new impairment/cover orchestration source in the resulting analysis.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def option_path(arguments: list[str], name: str) -> Path:
    try:
        return Path(arguments[arguments.index(name) + 1])
    except (ValueError, IndexError) as error:
        raise SystemExit(f"missing required forwarded option: {name}") from error


def main() -> int:
    arguments = sys.argv[1:]
    output = option_path(arguments, "--output")
    base_executor = Path(__file__).with_name("run-signed-scheduled-pilot.py")
    robustness_shell = Path(__file__).with_name(
        "run-signed-scheduled-presentation-robustness.sh"
    )
    subprocess.run(
        [sys.executable, str(base_executor), *arguments],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    report = json.loads(output.read_text())
    sources = report["source_sha256"]
    sources["base_executor"] = sources.pop("executor")
    sources["base_pilot_shell"] = sources.pop("pilot_shell")
    sources["robustness_wrapper"] = sha256(Path(__file__))
    sources["robustness_shell"] = sha256(robustness_shell)
    report.update(
        {
            "schema": "vc-unlinkability.edc-scheduled-presentation-robustness/v1",
            "classification": (
                "signed-controlled-presentation-level-transport-robustness-run"
            ),
            "transport_intervention": {
                "transparent_tcp_proxy": True,
                "tls_terminated_by_proxy": False,
                "latency_ms_per_read": 25.0,
                "jitter_ms_per_read": 20.0,
                "rate_bytes_per_second": 200000.0,
                "packet_loss_injected": False,
            },
            "same_origin_cover_configured": True,
            "claim_boundary": (
                "Fresh signed EDC presentation-level robustness run around the "
                "unchanged native BitstringStatusListRevocationService. The issuer "
                "TLS path traverses a transparent impaired TCP proxy and carries "
                "presentation-blind same-origin health cover. This controlled "
                "localhost intervention is not native EDC product behavior, an "
                "Internet/mobile emulation, or an equivalence result."
            ),
        }
    )
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {
                "result": report["result"],
                "run_id": report["run_id"],
                "scheduled_fetches_at_presentation_end": report["scheduled_fetches"],
                "status_presentations": report["counts"]["presentation_status"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
