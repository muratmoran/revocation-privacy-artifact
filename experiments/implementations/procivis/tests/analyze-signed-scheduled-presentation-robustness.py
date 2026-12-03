#!/usr/bin/env python3
"""Wrap the frozen Procivis scheduled analyzer for the robustness cell."""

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
    base_analyzer = Path(__file__).with_name("analyze-signed-scheduled-pilot.py")
    subprocess.run(
        [sys.executable, str(base_analyzer), *arguments],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    report = json.loads(output.read_text())
    sources = report["source_sha256"]
    sources["base_analyzer"] = sources.pop("analyzer")
    sources["robustness_shell"] = sources.pop("runner")
    sources["robustness_wrapper"] = sha256(Path(__file__))
    report.update(
        {
            "schema": "vc-unlinkability.procivis-scheduled-presentation-robustness/v1",
            "classification": "signed-controlled-presentation-level-transport-robustness-run",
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
                "Fresh signed Procivis presentation-level robustness run around "
                "the unchanged native final-response and Bitstring loader path "
                "behind a verifier-owned mirror. The issuer TLS path traverses "
                "a transparent impaired proxy with presentation-blind same-origin "
                "health cover. This is not native scheduled-product behaviour, "
                "Internet/mobile emulation, or equivalence evidence."
            ),
        }
    )
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"result": report["result"], "run_id": report["run_id"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
