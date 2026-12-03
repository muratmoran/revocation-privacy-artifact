#!/usr/bin/env python3
"""Run prospective revision-3 plans with the SpruceID completion barrier."""

from __future__ import annotations

from pathlib import Path
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common import run_prospective_cross_stack_presentation_batch as base


base_command = base.command


def revision_3_command(project: Path, stack: str, job: dict[str, object]):
    argv, environment = base_command(project, stack, job)
    if stack == "spruceid":
        argv = [
            str(
                project
                / "experiments/implementations/spruceid/tests/"
                "run-prospective-scheduled-presentation-robustness-v3.sh"
            )
        ]
    return argv, environment


def main() -> int:
    base.command = revision_3_command
    return int(base.main())


if __name__ == "__main__":
    raise SystemExit(main())
