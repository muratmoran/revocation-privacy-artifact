#!/usr/bin/env python3
"""Add a bounded scheduler-completion barrier to the frozen SpruceID executor."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import time


def option_path(arguments: list[str], name: str) -> Path:
    try:
        return Path(arguments[arguments.index(name) + 1]).resolve()
    except (ValueError, IndexError) as error:
        raise SystemExit(f"missing required forwarded option: {name}") from error


def main() -> int:
    arguments = sys.argv[1:]
    manifest_path = option_path(arguments, "--plan-manifest")
    scheduler_path = option_path(arguments, "--scheduler-log")
    manifest = json.loads(manifest_path.read_text())
    expected_rows = int(manifest["design"]["expected_scheduler_ticks"]) + 1

    executor_path = Path(__file__).with_name("run-signed-scheduled-pilot.py")
    spec = importlib.util.spec_from_file_location(
        "spruceid_frozen_scheduled_pilot", executor_path
    )
    if spec is None or spec.loader is None:
        raise SystemExit(f"could not load frozen executor: {executor_path}")
    executor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(executor)
    original_read_jsonl = executor.read_jsonl

    def read_jsonl_with_completion_barrier(path: Path):
        resolved = Path(path).resolve()
        if resolved != scheduler_path:
            return original_read_jsonl(path)
        deadline = time.monotonic() + 10.0
        while True:
            rows = original_read_jsonl(path)
            if len(rows) >= expected_rows or time.monotonic() >= deadline:
                return rows
            time.sleep(0.05)

    executor.read_jsonl = read_jsonl_with_completion_barrier
    return int(executor.main())


if __name__ == "__main__":
    raise SystemExit(main())
