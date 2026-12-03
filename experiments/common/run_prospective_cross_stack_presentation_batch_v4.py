#!/usr/bin/env python3
"""Execute clean revision-4 plans with the revision-3 acquisition barrier."""

from __future__ import annotations

from pathlib import Path
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.run_prospective_cross_stack_presentation_batch_v3 import main


if __name__ == "__main__":
    raise SystemExit(main())
