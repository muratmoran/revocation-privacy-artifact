#!/usr/bin/env python3
"""Replay the published analysis from frozen inputs and retained measurements."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = Path("experiments/evidence")
COMMON = Path("experiments/common")
RESEARCH = Path("revocation-privacy-research")
CONTROLS = RESEARCH / "controls"
RESULTS = RESEARCH / "results"


def digest(relative):
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def verify_hashlist(path):
    for line in (ROOT / path).read_text().splitlines():
        expected, relative = line.split("  ", 1)
        if digest(relative) != expected:
            raise SystemExit(f"Checksum mismatch for {relative}")


def run(script, *args):
    return subprocess.run(
        [sys.executable, "-B", str(script), *(str(arg) for arg in args)],
        cwd=ROOT, stdout=subprocess.PIPE, check=True,
    ).stdout


def compare(actual, expected):
    if actual != (ROOT / expected).read_bytes():
        raise SystemExit(f"Regenerated output differs from {expected}")
    print(f"Passed  {expected}", flush=True)


def verify_did():
    freeze = json.loads((ROOT / RESULTS / "did-confirmatory-freeze.json").read_text())
    for relative, expected in freeze["sha256"].items():
        if digest(relative) != expected:
            raise SystemExit(f"D5 frozen input mismatch for {relative}")
    print(f"Passed  D5 freeze ({len(freeze['sha256'])} inputs)", flush=True)
    verify_hashlist(RESULTS / "edc-did-window-freeze.sha256")
    for prefix in ("did-confirmatory", "did-confirmation-dry"):
        analysis = run(
            CONTROLS / "did_confirmation_data.py", "analyze",
            "--plan", RESULTS / f"{prefix}-inputs.json",
            "--trace", RESULTS / f"{prefix}-run.log",
        )
        compare(analysis, RESULTS / f"{prefix}-summary.json")
    analysis = run(CONTROLS / "check_edc_did_window_trace.py", RESULTS / "edc-did-window-trace.jsonl")
    compare(analysis, RESULTS / "edc-did-window-summary.json")


def verify_baseline(scratch):
    primary = EVIDENCE / "scheduled-confirmatory-result"
    primary_summary = primary / "progress-summary.json"
    interval = EVIDENCE / "scheduled-interval-sweep-result"
    interval_summary = interval / "interval-sweep-summary.json"
    matched = EVIDENCE / "edc-matched-cache-result"
    crossover = EVIDENCE / "edc-cache-crossover"
    outage = EVIDENCE / "edc-outage-recovery"

    def replay(script, expected, *args):
        output = scratch / "output.json"
        run(COMMON / script, *args, "--output", output)
        compare(output.read_bytes(), expected)

    replay("analyze_scheduled_confirmatory_progress.py", primary_summary,
           "--plan-root", EVIDENCE / "scheduled-confirmatory-plan", "--result-root", primary)
    replay("analyze_scheduled_interval_sweep.py", interval_summary,
           "--plan-root", EVIDENCE / "scheduled-interval-sweep-plan", "--result-root", interval,
           "--primary-result", primary_summary)
    replay("analyze_edc_matched_cache.py", matched / "summary.json",
           "--cache-plan-root", EVIDENCE / "edc-matched-cache-plan", "--cache-root", matched / "cache",
           "--scheduled-plan-root", EVIDENCE / "scheduled-confirmatory-plan",
           "--scheduled-root", matched / "scheduled", "--july-root", primary)
    replay("analyze_edc_cache_crossover.py", Path(f"{crossover}-result") / "summary.json",
           "--plan-root", f"{crossover}-plan", "--result-root", f"{crossover}-result")
    replay("analyze_edc_outage_recovery_study.py", Path(f"{outage}-result") / "summary.json",
           "--plan-root", f"{outage}-plan", "--result-root", f"{outage}-result")
    robustness = EVIDENCE / "prospective-cross-stack-presentation-causal"
    replay("analyze_prospective_cross_stack_presentation_v4.py", Path(f"{robustness}-result") / "summary.json",
           "--plan-root", f"{robustness}-plan", "--result-root", f"{robustness}-result")
    replay("analyze_bayesian_event_inference.py", EVIDENCE / "bayesian-event-inference-result/summary.json",
           "--project-root", ".", "--pilot-result", EVIDENCE / "cross-stack-pilot/result.json",
           "--primary-result", primary_summary, "--interval-result", interval_summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--did-only", action="store_true", help="Replay DID results with the Python standard library")
    args = parser.parse_args()
    verify_hashlist("SHA256SUMS")
    print("Passed  release checksums", flush=True)
    verify_did()
    if not args.did_only:
        with tempfile.TemporaryDirectory() as scratch:
            verify_baseline(Path(scratch))


if __name__ == "__main__":
    main()
