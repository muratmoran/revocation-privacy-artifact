#!/usr/bin/env python3
"""Apply signed lifecycle transitions without receiving presentation events."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lifecycle", type=Path, required=True)
    parser.add_argument("--lists-dir", type=Path, required=True)
    parser.add_argument("--active-list", type=Path, required=True)
    parser.add_argument(
        "--list-suffix",
        default="jwt",
        choices=("jwt", "jsonld"),
        help="Representation suffix used by the stack-specific list fixtures.",
    )
    parser.add_argument("--start-epoch", type=float, required=True)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()
    events = [json.loads(line) for line in args.lifecycle.read_text().splitlines() if line.strip()]
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with args.log.open("w") as output:
        for event in events:
            target = args.start_epoch + float(event["planned_offset_seconds"])
            remaining = target - time.time()
            if remaining > 0:
                time.sleep(remaining)
            source = args.lists_dir / f"{event['lifecycle_phase']}.{args.list_suffix}"
            temporary = args.active_list.with_name(args.active_list.name + ".next")
            shutil.copyfile(source, temporary)
            os.replace(temporary, args.active_list)
            row = {
                "schema": "vc-unlinkability.lifecycle-controller-event/v1",
                "cycle": event["cycle"],
                "lifecycle_phase": event["lifecycle_phase"],
                "planned_offset_seconds": event["planned_offset_seconds"],
                "applied_epoch_seconds": time.time(),
                "presentation_schedule_received": False,
            }
            output.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
            output.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
