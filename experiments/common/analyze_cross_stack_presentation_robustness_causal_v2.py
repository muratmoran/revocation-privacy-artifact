#!/usr/bin/env python3
"""Prospectively declared causal refresh boundary for presentation runs."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any


ORIGINAL = '''    refresh = min(
        row["completed_epoch_seconds"]
        for row in scheduler
        if row["kind"] == "scheduled_tick" and row["completed_epoch_seconds"] >= transition
    )'''
CAUSAL = '''    refresh = min(
        row["completed_epoch_seconds"]
        for row in scheduler
        if row["kind"] == "scheduled_tick" and row["started_epoch_seconds"] >= transition
    )'''


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def causal_analyze_run(index: dict[str, Any], project: Path):
    """Load the signed base analyzer and replace its one declared predicate."""
    source_path = project / index["source_paths"]["cross_stack_analysis_primitives"]
    expected = index["source_sha256"]["cross_stack_analysis_primitives"]
    if sha256(source_path) != expected:
        raise SystemExit("frozen cross-stack analyzer source no longer matches the signed plan")
    source = source_path.read_text()
    if source.count(ORIGINAL) != 1:
        raise SystemExit("causal refresh rule no longer has one exact frozen source target")
    namespace = {
        "__file__": str(source_path),
        "__name__": "experiments.common._prospective_causal_cross_stack_analysis",
        "__package__": "experiments.common",
    }
    exec(compile(source.replace(ORIGINAL, CAUSAL), str(source_path), "exec"), namespace)
    return namespace["analyze_run"]


def analyze_run(
    *,
    index: dict[str, Any],
    binding: dict[str, Any],
    stack: str,
    plan_root: Path,
    result_root: Path,
    project: Path,
) -> dict[str, Any]:
    return causal_analyze_run(index, project)(
        index=index,
        binding=binding,
        stack=stack,
        plan_root=plan_root,
        result_root=result_root,
        project=project,
    )

