#!/usr/bin/env python3
"""Analyze the clean prospective causal-boundary three-stack replication."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common import analyze_prospective_cross_stack_presentation as base
from experiments.common.analyze_cross_stack_presentation_robustness_causal_v2 import (
    analyze_run,
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve(project: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else project / path


def main() -> int:
    project = Path(__file__).resolve().parents[2]
    try:
        plan_root = Path(sys.argv[sys.argv.index("--plan-root") + 1])
        output = Path(sys.argv[sys.argv.index("--output") + 1])
    except (ValueError, IndexError) as error:
        raise SystemExit("--plan-root and --output are required") from error
    index = json.loads((plan_root / "index.json").read_text())
    if int(index.get("plan_revision", 0)) != 4:
        raise SystemExit("not a clean prospective causal-boundary revision-4 plan")
    rule = index["predeclared_analysis"]["refresh_linearization_rule"]
    if (
        rule["qualifying_request"]
        != "scheduled tick with started_epoch_seconds >= revoked transition"
        or rule["refresh_effective_time"] != "qualifying tick completed_epoch_seconds"
        or rule["straddling_request"] != "not a post-transition refresh"
    ):
        raise SystemExit("unexpected prospective causal refresh rule")
    for name in (
        "aggregate_analyzer",
        "aggregate_analyzer_primitives",
        "causal_refresh_analysis",
        "cross_stack_analysis_primitives",
    ):
        path = resolve(project, index["source_paths"][name])
        if sha256(path) != index["source_sha256"][name]:
            raise SystemExit(f"stale prospective causal-analysis source: {name}")
    if resolve(project, index["source_paths"]["aggregate_analyzer"]) != Path(__file__).resolve():
        raise SystemExit("signed aggregate analyzer does not identify this source")

    base.analyze_bound_run = analyze_run
    with contextlib.redirect_stdout(io.StringIO()):
        result = int(base.main())
    report = json.loads(output.read_text())
    report["schema"] = (
        "vc-unlinkability.prospective-cross-stack-presentation-causal-summary/v2"
    )
    report["classification"] = (
        "completed-clean-prospective-causal-boundary-three-stack-replication"
    )
    report["design"]["refresh_linearization_rule"] = rule
    report["analysis_provenance"] = {
        name: {
            "path": index["source_paths"][name],
            "sha256": index["source_sha256"][name],
        }
        for name in (
            "aggregate_analyzer",
            "aggregate_analyzer_primitives",
            "causal_refresh_analysis",
            "cross_stack_analysis_primitives",
        )
    }
    report["source_sha256"] = sha256(Path(__file__))
    report["claim_boundary"] = (
        "The causal refresh linearization rule, all 36 independent schedules, sources, "
        "thresholds, and the three-stack intersection decision were signed before collection. "
        "Passing therefore supports a clean controlled-localhost prospective replication that "
        "scheduled TLS events are a weak presentation oracle at the 0.30 recall bound while "
        "remaining fetch-visible and fresh within six seconds. It is not an equivalence test, "
        "native-product policy, packet-loss result, Internet/mobile estimate, global-observer "
        "guarantee, or general unlinkability claim."
    )
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return result


if __name__ == "__main__":
    raise SystemExit(main())

