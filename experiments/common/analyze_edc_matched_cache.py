#!/usr/bin/env python3
"""Compare EDC native caching with scheduled refresh at a matched maximum age.

Inputs are 70 matched pairs collected on one frozen EDC build: a native-cache
run and a scheduled-refresh run of each primary presentation schedule. The 70
July EDC runs of the primary study serve only as a reproduction reference.

Endpoints (fixed in the signed analysis plan before data collection):

  E1  issuer-observer inference per arm: q, b, likelihood ratio q/b, and the
      posterior at the design prior 1/3, with 95% intervals from resampling
      whole runs (paired by schedule). A zero background count is reported
      with a one-sided 95% exact upper bound on b.
  E2  issuer status-list requests and bytes per run; paired cache/scheduled
      ratio of request counts with a 95% pair-bootstrap interval.
  E3  stale acceptances (revoked status-bearing presentations accepted) per
      arm, and the paired per-run difference with a 95% pair-bootstrap
      interval.
  E4  age of the list at each status-bearing presentation, from the most
      recent issuer download completed before the decision: mean, median,
      and maximum per arm (descriptive); over all presentations, and over
      presentations planned at least one interval (5 s) into the workload,
      which drops the scheduled arm's set-up bootstrap from the comparison
      (the dropped presentations are the same in both arms).
  R1  reproduction: for each new scheduled run, issuer request count within 1
      of the July run, window download indicators agreeing in at least 35 of
      36 windows, and stale acceptances within 1; plus E1-E4 for July.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import random
from typing import Any

SEED = 20261126
REPLICATES = int(__import__("os").environ.get("VCU_REPLICATES", 100_000))
PRIOR = 1.0 / 3.0
STEADY_STATE_OFFSET_SECONDS = 5.0


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def epoch(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def clopper_pearson_upper(successes: int, trials: int, alpha: float = 0.05) -> float:
    """One-sided exact upper bound; closed form for zero successes."""
    if successes == 0:
        return 1.0 - alpha ** (1.0 / trials)
    from scipy.stats import beta  # only needed for non-zero counts

    return float(beta.ppf(1.0 - alpha, successes + 1, trials - successes))


def load_run(directory: Path) -> dict[str, Any]:
    analysis = json.loads((directory / "analysis.json").read_text())
    audit = json.loads((directory / "admission-audit.json").read_text())
    if not audit.get("ok") or audit.get("mode") != "admit":
        raise RuntimeError(f"run not admitted: {directory}")
    origin = [
        row for row in read_jsonl(directory / "origin.jsonl")
        if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"
    ]
    gets = sorted(epoch(row["observed_at"]) for row in origin)
    windows = analysis["windows"]
    status = [w for w in windows if w["condition"] == "presentation_status"]
    controls = [w for w in windows if w["condition"] != "presentation_status"]
    ages = []
    for w in status:
        decided = epoch(w["action_completed_at"])
        started = epoch(w["action_started_at"])
        before = [g for g in gets if g <= decided]
        if not before:
            raise RuntimeError(f"no issuer download before a status decision in {directory}")
        ages.append((float(w["planned_action_offset_seconds"]), max(0.0, started - before[-1])))
    revoked = [w for w in status if w["lifecycle_phase"] == "revoked"]
    return {
        "run_id": analysis["run_id"],
        "status_windows": len(status),
        "control_windows": len(controls),
        "status_with_download": sum(w["origin_gets"] > 0 for w in status),
        "control_with_download": sum(w["origin_gets"] > 0 for w in controls),
        "indicators": [int(w["origin_gets"] > 0) for w in windows],
        "issuer_requests": len(origin),
        "issuer_bytes": sum(int(row.get("body_bytes_sent", 0)) for row in origin),
        "revoked_presentations": len(revoked),
        "stale_acceptances": sum(w["decision"] == "accept" for w in revoked),
        "ages": ages,
    }


def inference(runs: list[dict[str, Any]]) -> dict[str, float | None]:
    s = sum(r["status_with_download"] for r in runs)
    n_s = sum(r["status_windows"] for r in runs)
    c = sum(r["control_with_download"] for r in runs)
    n_c = sum(r["control_windows"] for r in runs)
    q = s / n_s
    b = c / n_c
    ratio = None if b == 0 else q / b
    posterior = None if (q * PRIOR + b * (1 - PRIOR)) == 0 else q * PRIOR / (q * PRIOR + b * (1 - PRIOR))
    return {"q": q, "b": b, "likelihood_ratio": ratio, "posterior_at_one_third": posterior,
            "status_windows": n_s, "control_windows": n_c, "control_windows_with_download": c}


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = fraction * (len(ordered) - 1)
    low = math.floor(position)
    high = math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache-plan-root", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--scheduled-plan-root", type=Path, required=True)
    parser.add_argument("--scheduled-root", type=Path, required=True)
    parser.add_argument("--july-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    cache_index = json.loads((args.cache_plan_root / "index.json").read_text())
    scheduled_index = json.loads((args.scheduled_plan_root / "index.json").read_text())
    scheduled_by_ordinal = {row["ordinal"]: row for row in scheduled_index["runs"]}
    pairs = []
    for row in cache_index["runs"]:
        ordinal = row["ordinal"]
        if row["ground_truth_sha256"] != scheduled_by_ordinal[ordinal]["ground_truth_sha256"]:
            raise RuntimeError(f"run {ordinal}: schedules are not matched")
        cache = load_run(args.cache_root / f"run-{ordinal:03d}" / "edc")
        scheduled = load_run(args.scheduled_root / f"run-{ordinal:03d}" / "edc")
        if cache["run_id"] != scheduled["run_id"]:
            raise RuntimeError(f"run {ordinal}: run identifiers differ")
        pairs.append({"ordinal": ordinal, "cache": cache, "scheduled": scheduled})

    rng = random.Random(SEED)
    n = len(pairs)
    boot: dict[str, list[float]] = {"ratio_requests": [], "diff_stale": [],
                                     "lr_scheduled": [], "post_scheduled": [],
                                     "q_cache": [], "b_cache": []}
    for _ in range(REPLICATES):
        sample = [pairs[rng.randrange(n)] for _ in range(n)]
        cache_req = sum(p["cache"]["issuer_requests"] for p in sample)
        sched_req = sum(p["scheduled"]["issuer_requests"] for p in sample)
        boot["ratio_requests"].append(cache_req / sched_req)
        boot["diff_stale"].append(
            sum(p["cache"]["stale_acceptances"] - p["scheduled"]["stale_acceptances"] for p in sample) / n
        )
        sched = inference([p["scheduled"] for p in sample])
        if sched["likelihood_ratio"] is not None:
            boot["lr_scheduled"].append(sched["likelihood_ratio"])
            boot["post_scheduled"].append(sched["posterior_at_one_third"])
        cache = inference([p["cache"] for p in sample])
        boot["q_cache"].append(cache["q"])
        boot["b_cache"].append(cache["b"])

    def interval(name: str) -> list[float]:
        return [percentile(boot[name], 0.025), percentile(boot[name], 0.975)]

    def summary(runs: list[dict[str, Any]]) -> dict[str, Any]:
        def age_stats(values: list[float]) -> dict[str, float | int]:
            return {"mean": sum(values) / len(values), "median": percentile(values, 0.5),
                    "maximum": max(values), "status_presentations": len(values)}

        ages = [a for r in runs for _, a in r["ages"]]
        steady = [a for r in runs for offset, a in r["ages"] if offset >= STEADY_STATE_OFFSET_SECONDS]
        return {
            "runs": len(runs),
            "inference": inference(runs),
            "background_upper_95_one_sided": clopper_pearson_upper(
                sum(r["control_with_download"] for r in runs), sum(r["control_windows"] for r in runs)
            ),
            "issuer_requests_total": sum(r["issuer_requests"] for r in runs),
            "issuer_requests_per_run_mean": sum(r["issuer_requests"] for r in runs) / len(runs),
            "issuer_bytes_total": sum(r["issuer_bytes"] for r in runs),
            "revoked_presentations": sum(r["revoked_presentations"] for r in runs),
            "stale_acceptances": sum(r["stale_acceptances"] for r in runs),
            "list_age_seconds": age_stats(ages),
            "list_age_seconds_after_first_interval": age_stats(steady),
        }

    arms = {arm: summary([p[arm] for p in pairs]) for arm in ("cache", "scheduled")}
    arms["cache"]["inference_intervals_95"] = {"q": interval("q_cache"), "b": interval("b_cache")}
    arms["scheduled"]["inference_intervals_95"] = {
        "likelihood_ratio": interval("lr_scheduled"), "posterior_at_one_third": interval("post_scheduled"),
    }

    july = [load_run(args.july_root / f"run-{p['ordinal']:03d}" / "edc") for p in pairs]
    reproduction = []
    for p, original in zip(pairs, july):
        fresh = p["scheduled"]
        ordinal = p["ordinal"]
        if fresh["run_id"] != original["run_id"]:
            raise RuntimeError(f"run {ordinal}: July run identifier differs")
        agreement = sum(a == b for a, b in zip(fresh["indicators"], original["indicators"]))
        reproduction.append({
            "ordinal": ordinal,
            "issuer_requests": [original["issuer_requests"], fresh["issuer_requests"]],
            "window_indicator_agreement": agreement,
            "stale_acceptances": [original["stale_acceptances"], fresh["stale_acceptances"]],
            "pass": (abs(fresh["issuer_requests"] - original["issuer_requests"]) <= 1
                     and agreement >= 35
                     and abs(fresh["stale_acceptances"] - original["stale_acceptances"]) <= 1),
        })

    report = {
        "schema": "vc-unlinkability.edc-matched-cache-summary/v1",
        "classification": "edc-matched-cache-vs-scheduled-comparison",
        "pairs": n,
        "native_cache_lifetime_ms": cache_index["native_cache_lifetime_ms"],
        "scheduled_interval_seconds": scheduled_index["scheduled_interval_seconds"],
        "bootstrap": {"replicates": REPLICATES, "seed": SEED, "unit": "matched schedule pair"},
        "arms": arms,
        "paired": {
            "issuer_request_ratio_cache_over_scheduled": arms["cache"]["issuer_requests_total"] / arms["scheduled"]["issuer_requests_total"],
            "issuer_request_ratio_interval_95": interval("ratio_requests"),
            "stale_acceptances_difference_per_run_cache_minus_scheduled": (arms["cache"]["stale_acceptances"] - arms["scheduled"]["stale_acceptances"]) / n,
            "stale_acceptances_difference_interval_95": interval("diff_stale"),
        },
        "reproduction": {
            "july_scheduled": summary(july),
            "runs": reproduction,
            "runs_within_tolerance": sum(r["pass"] for r in reproduction),
            "runs_outside_tolerance": [r["ordinal"] for r in reproduction if not r["pass"]],
        },
        "per_pair": [
            {"ordinal": p["ordinal"],
             "cache": {k: p["cache"][k] for k in ("issuer_requests", "status_with_download", "control_with_download", "stale_acceptances")},
             "scheduled": {k: p["scheduled"][k] for k in ("issuer_requests", "status_with_download", "control_with_download", "stale_acceptances")}}
            for p in pairs
        ],
        "inputs": {
            "cache_plan_index_sha256": sha256(args.cache_plan_root / "index.json"),
            "scheduled_plan_index_sha256": sha256(args.scheduled_plan_root / "index.json"),
        },
        "source_sha256": sha256(Path(__file__)),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k not in ("per_pair",)}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
