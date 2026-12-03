#!/usr/bin/env python3
"""Execute fresh prospective presentation-robustness plans by stack."""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess


STACKS = ("edc", "spruceid", "procivis")


def command(project: Path, stack: str, job: dict[str, object]) -> tuple[list[str], dict[str, str]]:
    environment = os.environ.copy()
    if stack == "edc":
        script = project / "experiments/implementations/edc/tests/run-signed-scheduled-presentation-robustness.sh"
        environment.update(
            {
                "EDC_ROBUSTNESS_PLAN": str(job["plan"]),
                "EDC_ROBUSTNESS_OUTPUT_DIR": str(job["output"]),
                "EDC_ROBUSTNESS_PROXY_PORT": "39401",
                "EDC_ROBUSTNESS_BACKEND_PORT": "39402",
                "EDC_ROBUSTNESS_MIRROR_PORT": "39403",
                "EDC_ROBUSTNESS_ADAPTER_PORT": "18401",
                "EDC_ROBUSTNESS_PROXY_SEED": str(job["proxy_seed"]),
                "EDC_ROBUSTNESS_SKIP_PREPARE": "1",
            }
        )
    elif stack == "spruceid":
        script = project / "experiments/implementations/spruceid/tests/run-signed-scheduled-presentation-robustness.sh"
        environment.update(
            {
                "SPRUCE_ROBUSTNESS_PLAN": str(job["plan"]),
                "SPRUCE_ROBUSTNESS_OUTPUT_DIR": str(job["output"]),
                "SPRUCE_ROBUSTNESS_PROXY_PORT": "39501",
                "SPRUCE_ROBUSTNESS_BACKEND_PORT": "39502",
                "SPRUCE_ROBUSTNESS_PROXY_SEED": str(job["proxy_seed"]),
                "SPRUCE_ROBUSTNESS_SKIP_BUILD": "1",
            }
        )
    else:
        script = project / "experiments/implementations/procivis/tests/run-signed-scheduled-presentation-robustness.sh"
        environment.update(
            {
                "PROCIVIS_ROBUSTNESS_PLAN": str(job["plan"]),
                "PROCIVIS_ROBUSTNESS_OUTPUT_DIR": str(job["output"]),
                "PROCIVIS_ROBUSTNESS_PROXY_PORT": "39511",
                "PROCIVIS_ROBUSTNESS_BACKEND_PORT": "39512",
                "PROCIVIS_ROBUSTNESS_MIRROR_PORT": "39513",
                "PROCIVIS_ROBUSTNESS_PROXY_SEED": str(job["proxy_seed"]),
            }
        )
    return [str(script)], environment


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--stack", choices=STACKS, action="append")
    parser.add_argument("--run-from", type=int, default=1)
    parser.add_argument("--run-to", type=int, default=12)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    index = json.loads((args.plan_root / "index.json").read_text())
    stacks = args.stack or list(STACKS)
    if args.run_from < 1 or args.run_to > len(index["runs"]) or args.run_from > args.run_to:
        raise SystemExit("invalid run range")
    project = Path(__file__).resolve().parents[2]
    jobs = []
    for binding in index["runs"]:
        ordinal = int(binding["ordinal"])
        if not args.run_from <= ordinal <= args.run_to:
            continue
        for stack in stacks:
            record = binding["plans"][stack]
            jobs.append(
                {
                    "ordinal": ordinal,
                    "stack": stack,
                    "run_id": record["run_id"],
                    "plan": str((args.plan_root / record["manifest"]).resolve()),
                    "output": str((args.evidence_root / f"run-{ordinal:03d}" / stack).resolve()),
                    "proxy_seed": record["proxy_seed"],
                }
            )
    if not args.execute:
        print(
            json.dumps(
                {
                    "classification": "prospective-cross-stack-presentation-batch-dry-run",
                    "jobs": jobs,
                },
                indent=2,
            )
        )
        return 0

    if "edc" in stacks:
        subprocess.run(
            [str(project / "experiments/implementations/edc/prepare.sh")],
            cwd=project,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    if "spruceid" in stacks:
        subprocess.run(
            [str(project / "experiments/implementations/spruceid/prepare.sh")],
            cwd=project,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    args.evidence_root.mkdir(parents=True, exist_ok=True)
    log_dir = args.evidence_root / "_batch-logs"
    log_dir.mkdir(exist_ok=True)
    progress_path = args.evidence_root / "progress.jsonl"
    with progress_path.open("a") as progress:
        for job in jobs:
            output = Path(str(job["output"]))
            if output.exists() and any(output.iterdir()):
                raise SystemExit(f"refusing to overwrite completed/partial run: {output}")
            argv, environment = command(project, str(job["stack"]), job)
            started = datetime.datetime.now(datetime.timezone.utc).isoformat()
            progress.write(json.dumps({**job, "event": "started", "at": started}, sort_keys=True) + "\n")
            progress.flush()
            log = log_dir / f"run-{int(job['ordinal']):03d}-{job['stack']}.log"
            attempt = 1
            while log.exists():
                attempt += 1
                log = log_dir / f"run-{int(job['ordinal']):03d}-{job['stack']}.attempt-{attempt:03d}.log"
            try:
                with log.open("w") as handle:
                    result = subprocess.run(
                        argv,
                        cwd=project,
                        env=environment,
                        stdout=handle,
                        stderr=subprocess.STDOUT,
                    )
            except OSError as error:
                completed = datetime.datetime.now(datetime.timezone.utc).isoformat()
                progress.write(
                    json.dumps(
                        {
                            **job,
                            "event": "launch_failed",
                            "at": completed,
                            "error": f"{type(error).__name__}: {error}",
                            "log": str(log),
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
                progress.flush()
                raise SystemExit(f"job could not launch: {job['stack']} run {job['ordinal']}: {error}") from error
            completed = datetime.datetime.now(datetime.timezone.utc).isoformat()
            progress.write(
                json.dumps(
                    {
                        **job,
                        "event": "completed",
                        "at": completed,
                        "exit_code": result.returncode,
                        "log": str(log),
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            progress.flush()
            if result.returncode != 0:
                raise SystemExit(f"job failed: {job['stack']} run {job['ordinal']}; inspect {log}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
