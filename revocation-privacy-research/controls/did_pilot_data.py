"""Generate the loopback DID pilot inputs and summarize its retained results."""

import argparse
import json
import random
import statistics
from pathlib import Path


POLICIES = ("direct", "cache", "scheduled")


def make_plan():
    seed = 120226
    rng = random.Random(seed)
    runs = []
    for number in range(12):
        windows = ["status"] * 3 + ["no-status"] * 3 + ["empty"] * 6
        order = list(POLICIES)
        rng.shuffle(windows)
        phase_ms = rng.randrange(375)
        rng.shuffle(order)
        runs.append({"run": number, "windows": windows, "phase_ms": phase_ms, "order": order})
    return {"seed": seed, "window_ms": 125, "period_ms": 375,
            "presentation_offset_ms": 15, "runs": runs}


def ratios(counts):
    present, empty, present_total, empty_total = counts
    q, b = present / present_total, empty / empty_total
    return {"difference": q - b, "ratio": q / b if b else None}


def sum_counts(rows):
    return tuple(sum(column) for column in zip(*rows))


def summarize(plan, evidence):
    assert len(plan["runs"]) == len(evidence["runs"])
    per_policy = {policy: [] for policy in POLICIES}
    for expected, run in zip(plan["runs"], evidence["runs"]):
        assert expected == run["plan"]
        assert [arm["policy"] for arm in run["arms"]] == expected["order"]
        for arm in run["arms"]:
            counts = dict.fromkeys(("status", "no-status", "empty"), 0)
            outside = 0
            occupied = set()
            for arrival in arm["origin_arrival_us"]:
                slot = arrival // (1000 * plan["window_ms"])
                if 0 <= slot < len(expected["windows"]):
                    occupied.add(slot)
                else:
                    outside += 1
            for slot in occupied:
                counts[expected["windows"][slot]] += 1
            per_policy[arm["policy"]].append((counts, len(arm["origin_arrival_us"]), outside))

    summary = {}
    for policy, rows in per_policy.items():
        hits = {label: sum(counts[label] for counts, _, _ in rows) for label in rows[0][0]}
        summary[policy] = {
            "windows_with_get": hits,
            "total_gets": sum(total for _, total, _ in rows),
            "outside_interval": sum(outside for _, _, outside in rows),
            **ratios((hits["status"] + hits["no-status"], hits["empty"], 6 * len(rows), 6 * len(rows))),
        }

    rng = random.Random(719226)
    counts_by_run = [
        (counts["status"] + counts["no-status"], counts["empty"], 6, 6)
        for counts, _, _ in per_policy["scheduled"]
    ]
    draws = {"difference": [], "ratio": []}
    for _ in range(10_000):
        for metric, value in ratios(sum_counts(rng.choices(counts_by_run, k=len(counts_by_run)))).items():
            if value is not None:
                draws[metric].append(value)
    summary["scheduled"]["bootstrap"] = {
        metric: {"defined_draws": len(values), "percentile_95": statistics.quantiles(values, n=40, method="inclusive")[::38]}
        for metric, values in draws.items()
    }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, help="Saved plan, used when analyzing evidence")
    parser.add_argument("--evidence", type=Path, help="Raw pilot JSON")
    args = parser.parse_args()
    if bool(args.plan) != bool(args.evidence):
        parser.error("analysis requires both --plan and --evidence")
    result = (summarize(json.loads(args.plan.read_text()), json.loads(args.evidence.read_text()))
              if args.plan else make_plan())
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
