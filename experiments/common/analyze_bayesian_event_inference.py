#!/usr/bin/env python3
"""Quantify fetch-conditioned event inference on the signed 2/5/10 s runs."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import random
from typing import Any


STACKS = ("spruceid", "edc", "procivis")
INTERVALS = (2.0, 5.0, 10.0)
BOOTSTRAP_REPLICATES = 100_000
CONFIDENCE = 0.95


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def quantile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = probability * (len(ordered) - 1)
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def interval(values: list[float]) -> list[float]:
    tail = (1.0 - CONFIDENCE) / 2.0
    return [quantile(values, tail), quantile(values, 1.0 - tail)]


def metrics(status_fetch: int, status: int, control_fetch: int, control: int) -> dict[str, float | None]:
    prior = status / (status + control)
    q = status_fetch / status
    b = control_fetch / control
    if q <= 0.0 or b <= 0.0:
        raise ValueError("the fetch likelihood ratio is undefined at a zero empirical probability")
    likelihood_ratio = q / b
    posterior = q * prior / (q * prior + b * (1.0 - prior))
    signed_shift = posterior - prior
    root_ratio = math.sqrt(likelihood_ratio)
    robust_advantage = abs(root_ratio - 1.0) / (root_ratio + 1.0)
    return {
        "prior": prior,
        "q": q,
        "b": b,
        "likelihood_ratio": likelihood_ratio,
        "log_likelihood_ratio": math.log(likelihood_ratio),
        "posterior": posterior,
        "signed_shift": signed_shift,
        "absolute_advantage": abs(signed_shift),
        "prior_robust_maximum_advantage": robust_advantage,
        "prior_at_robust_maximum": None if likelihood_ratio == 1.0 else 1.0 / (1.0 + root_ratio),
    }


def compact_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "ordinal": int(row["ordinal"]),
        "run_id": row["run_id"],
        "status_windows": int(row["status_windows"]),
        "status_windows_with_fetch": int(row["status_windows_with_fetch"]),
        "control_windows": int(row["control_windows"]),
        "control_windows_with_fetch": int(row["control_windows_with_fetch"]),
    }


def load_rows(primary_path: Path, extension_path: Path) -> dict[float, dict[str, list[dict[str, Any]]]]:
    primary = json.loads(primary_path.read_text())
    extension = json.loads(extension_path.read_text())
    if primary.get("classification") != "confirmatory-result" or primary.get("completed_matched_seeds") != 70:
        raise SystemExit("the five-second input is not the completed confirmatory result")
    if extension.get("classification") != "completed-post-confirmatory-paired-interval-robustness-result":
        raise SystemExit("the interval-extension input is not complete")
    rows: dict[float, dict[str, list[dict[str, Any]]]] = {
        value: {stack: [] for stack in STACKS} for value in INTERVALS
    }
    for record in primary["completed_runs"]:
        for stack in STACKS:
            rows[5.0][stack].append(compact_row({
                "ordinal": record["ordinal"],
                "run_id": record["run_id"],
                **record["stacks"][stack],
            }))
    for record in extension["run_level_extension_results"]:
        value = float(record["scheduled_interval_seconds"])
        if value not in {2.0, 10.0} or record["implementation"] not in STACKS:
            raise SystemExit("unexpected extension cell")
        rows[value][record["implementation"]].append(compact_row(record))
    for value in INTERVALS:
        expected = 70 if value == 5.0 else 5
        for stack in STACKS:
            rows[value][stack].sort(key=lambda row: row["ordinal"])
            if len(rows[value][stack]) != expected:
                raise SystemExit(f"unexpected run count for {value:g}s {stack}")
            if any(row["status_windows"] != 12 or row["control_windows"] != 24 for row in rows[value][stack]):
                raise SystemExit(f"unexpected event/null allocation for {value:g}s {stack}")
    return rows


def wilson(successes: int, total: int) -> list[float]:
    z = 1.959963984540054
    probability = successes / total
    denominator = 1.0 + z * z / total
    centre = (probability + z * z / (2.0 * total)) / denominator
    margin = z * math.sqrt(
        (probability * (1.0 - probability) + z * z / (4.0 * total)) / total
    ) / denominator
    return [centre - margin, centre + margin]


def load_pilot_policy_cells(project_root: Path, pilot_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    pilot = json.loads(pilot_path.read_text())
    if pilot.get("classification") != "signed-controlled-cross-stack-pilot-result":
        raise SystemExit("the direct/native pilot input is not the signed controlled result")
    expected = {("spruceid", "direct"), ("procivis", "native_cache")}
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {key: [] for key in expected}
    raw_inputs: list[dict[str, Any]] = []
    for run in pilot["runs"]:
        key = (run["implementation"], run["policy"])
        if key not in expected:
            raise SystemExit(f"unexpected pilot policy cell: {key}")
        descriptor = run["inputs"]["analysis"]
        analysis_path = project_root / descriptor["path"]
        if sha256(analysis_path) != descriptor["sha256"] or analysis_path.stat().st_size != descriptor["bytes"]:
            raise SystemExit(f"pilot analysis artifact mismatch: {analysis_path}")
        analysis = json.loads(analysis_path.read_text())
        if not analysis.get("plan_signature_valid") or analysis["policy"] != run["policy"]:
            raise SystemExit(f"pilot analysis identity mismatch: {analysis_path}")
        status = [row for row in analysis["windows"] if row["condition"] == "presentation_status"]
        controls = [row for row in analysis["windows"] if row["condition"] != "presentation_status"]
        compact = {
            "run_id": analysis["run_id"],
            "status_windows": len(status),
            "status_windows_with_fetch": sum(int(row["origin_gets"]) > 0 for row in status),
            "control_windows": len(controls),
            "control_windows_with_fetch": sum(int(row["origin_gets"]) > 0 for row in controls),
        }
        if compact["status_windows"] != 12 or compact["control_windows"] != 24:
            raise SystemExit(f"unexpected pilot event/null allocation: {analysis_path}")
        groups[key].append(compact)
        raw_inputs.append({
            "path": descriptor["path"],
            "bytes": descriptor["bytes"],
            "sha256": descriptor["sha256"],
        })
    summaries: dict[str, Any] = {}
    for implementation, policy in sorted(expected):
        rows = groups[(implementation, policy)]
        if len(rows) != 3:
            raise SystemExit(f"unexpected pilot run count: {implementation} {policy}")
        status = sum(row["status_windows"] for row in rows)
        status_fetch = sum(row["status_windows_with_fetch"] for row in rows)
        controls = sum(row["control_windows"] for row in rows)
        control_fetch = sum(row["control_windows_with_fetch"] for row in rows)
        q = status_fetch / status
        b = control_fetch / controls
        prior = status / (status + controls)
        if q <= 0.0 or b != 0.0:
            raise SystemExit("the retained pilot zero-background boundary changed")
        pooled = pilot["pooled"][implementation]
        key = f"{implementation}_{policy}"
        summaries[key] = {
            "implementation": implementation,
            "policy": policy,
            "independent_run_clusters": len(rows),
            "status_windows": status,
            "status_windows_with_fetch": status_fetch,
            "control_windows": controls,
            "control_windows_with_fetch": control_fetch,
            "presentation_conditioned_fetch_probability_q": {
                "estimate": q,
                "window_level_wilson_95_descriptive_only": wilson(status_fetch, status),
            },
            "null_window_fetch_probability_b": {
                "estimate": b,
                "window_level_wilson_95_descriptive_only": wilson(control_fetch, controls),
            },
            "absolute_risk_difference_q_minus_b": q - b,
            "inside_primary_point_margin_without_an_equivalence_test": abs(q - b) < 0.10,
            "fetch_likelihood_ratio_q_over_b": {
                "estimate": "positive-infinity",
                "reason": "q>0 and b=0 in the admitted pilot windows",
            },
            "posterior_event_probability_after_fetch_at_experimental_prior": {
                "experimental_prior": prior,
                "estimate": 1.0,
                "absolute_advantage": 1.0 - prior,
            },
            "prior_robust_posterior_advantage": {
                "supremum": 1.0,
                "attained": False,
                "reason": "the q/b likelihood-ratio limit is positive infinity",
            },
            "revocation_correctness": {
                "correct": pooled["revoked_correct"],
                "presentations": pooled["revoked"],
                "rate": pooled["revocation_correctness_rate"],
            },
            "run_cluster_pattern": [
                [
                    row["status_windows_with_fetch"], row["status_windows"],
                    row["control_windows_with_fetch"], row["control_windows"],
                ]
                for row in rows
            ],
            "uncertainty_boundary": (
                "Three run clusters have the same zero-background pattern, so cluster resampling is degenerate and "
                "no finite likelihood-ratio interval or equivalence test is reported. Wilson intervals treat windows "
                "as independent and are retained only as the original descriptive pilot calibration."
            ),
        }
    raw_inputs.sort(key=lambda row: row["path"])
    return summaries, raw_inputs


def seed_for(rows: list[dict[str, Any]]) -> int:
    material = json.dumps(
        [
            [
                row["status_windows_with_fetch"], row["status_windows"],
                row["control_windows_with_fetch"], row["control_windows"],
            ]
            for row in rows
        ],
        separators=(",", ":"),
    ).encode()
    return int.from_bytes(hashlib.sha256(material).digest()[:16], "big")


def aggregate(rows: list[dict[str, Any]]) -> dict[str, float | None]:
    return metrics(
        sum(row["status_windows_with_fetch"] for row in rows),
        sum(row["status_windows"] for row in rows),
        sum(row["control_windows_with_fetch"] for row in rows),
        sum(row["control_windows"] for row in rows),
    )


def summarize_cell(rows: list[dict[str, Any]]) -> dict[str, Any]:
    point = aggregate(rows)
    rng = random.Random(seed_for(rows))
    draws: dict[str, list[float]] = {
        name: [] for name in (
            "q", "b", "likelihood_ratio", "log_likelihood_ratio", "posterior",
            "signed_shift", "absolute_advantage", "prior_robust_maximum_advantage",
        )
    }
    for _ in range(BOOTSTRAP_REPLICATES):
        sampled = [rows[rng.randrange(len(rows))] for _ in rows]
        values = aggregate(sampled)
        for name in draws:
            draws[name].append(float(values[name]))
    return {
        "independent_run_clusters": len(rows),
        "status_windows": sum(row["status_windows"] for row in rows),
        "status_windows_with_fetch": sum(row["status_windows_with_fetch"] for row in rows),
        "control_windows": sum(row["control_windows"] for row in rows),
        "control_windows_with_fetch": sum(row["control_windows_with_fetch"] for row in rows),
        "experimental_event_prior": point["prior"],
        "presentation_conditioned_fetch_probability_q": {
            "estimate": point["q"], "run_cluster_bootstrap_95": interval(draws["q"]),
        },
        "null_window_fetch_probability_b": {
            "estimate": point["b"], "run_cluster_bootstrap_95": interval(draws["b"]),
        },
        "fetch_likelihood_ratio_q_over_b": {
            "estimate": point["likelihood_ratio"],
            "run_cluster_bootstrap_95": interval(draws["likelihood_ratio"]),
        },
        "log_fetch_likelihood_ratio": {
            "estimate": point["log_likelihood_ratio"],
            "run_cluster_bootstrap_95": interval(draws["log_likelihood_ratio"]),
        },
        "posterior_event_probability_after_fetch": {
            "estimate": point["posterior"],
            "run_cluster_bootstrap_95": interval(draws["posterior"]),
        },
        "posterior_minus_prior_signed_shift": {
            "estimate": point["signed_shift"],
            "run_cluster_bootstrap_95": interval(draws["signed_shift"]),
        },
        "absolute_posterior_advantage_at_experimental_prior": {
            "estimate": point["absolute_advantage"],
            "bootstrap_distribution_95th_percentile": quantile(draws["absolute_advantage"], 0.95),
        },
        "maximum_posterior_advantage_over_all_non_degenerate_priors": {
            "estimate": point["prior_robust_maximum_advantage"],
            "attaining_prior": point["prior_at_robust_maximum"],
            "bootstrap_distribution_95th_percentile": quantile(
                draws["prior_robust_maximum_advantage"], 0.95
            ),
        },
        "saturation_warning": (
            "Every run has q=b=1 at w=T; cluster resampling therefore collapses to zero uncertainty. "
            "This is a scoring-window saturation result, not evidence that unobserved phases have zero variance."
            if point["q"] == 1.0 and point["b"] == 1.0 else None
        ),
    }


def paired_two_ten(low: list[dict[str, Any]], high: list[dict[str, Any]]) -> dict[str, Any]:
    if [(row["ordinal"], row["run_id"]) for row in low] != [
        (row["ordinal"], row["run_id"]) for row in high
    ]:
        raise SystemExit("the two-/ten-second extension rows are not paired")
    low_point = aggregate(low)
    high_point = aggregate(high)
    rng = random.Random(seed_for(low + high))
    names = ("log_likelihood_ratio", "signed_shift", "prior_robust_maximum_advantage")
    draws = {name: [] for name in names}
    for _ in range(BOOTSTRAP_REPLICATES):
        indices = [rng.randrange(len(low)) for _ in low]
        low_values = aggregate([low[index] for index in indices])
        high_values = aggregate([high[index] for index in indices])
        for name in names:
            draws[name].append(float(high_values[name]) - float(low_values[name]))
    return {
        "paired_schedule_seeds": len(low),
        "ten_minus_two_second_log_likelihood_ratio": {
            "estimate": float(high_point["log_likelihood_ratio"]) - float(low_point["log_likelihood_ratio"]),
            "paired_run_cluster_bootstrap_95": interval(draws["log_likelihood_ratio"]),
        },
        "ten_minus_two_second_signed_posterior_shift": {
            "estimate": float(high_point["signed_shift"]) - float(low_point["signed_shift"]),
            "paired_run_cluster_bootstrap_95": interval(draws["signed_shift"]),
        },
        "ten_minus_two_second_prior_robust_advantage": {
            "estimate": float(high_point["prior_robust_maximum_advantage"]) - float(low_point["prior_robust_maximum_advantage"]),
            "paired_run_cluster_bootstrap_95": interval(draws["prior_robust_maximum_advantage"]),
        },
        "interpretation": "descriptive five-pair post-confirmatory contrast; not an equivalence test",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--pilot-result", type=Path, required=True)
    parser.add_argument("--primary-result", type=Path, required=True)
    parser.add_argument("--interval-result", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = load_rows(args.primary_result, args.interval_result)
    pilot_cells, pilot_raw_inputs = load_pilot_policy_cells(args.project_root, args.pilot_result)
    report = {
        "schema": "vc-unlinkability.bayesian-event-inference/v2",
        "classification": "completed-post-result-exploratory-policy-and-interval-event-inference",
        "method": {
            "event_prior": "fixed by every signed schedule at 12 presentation and 24 null windows (pi=1/3)",
            "uncertainty": "nonparametric percentile bootstrap over independent signed schedule runs",
            "bootstrap_replicates": BOOTSTRAP_REPLICATES,
            "bootstrap_confidence": CONFIDENCE,
            "stack_handling": "each stack is reported separately; matched executions are not pooled as independent replications",
            "five_second_handling": "completed 70-seed primary result used as a reference, not added to the paired extension inference",
            "two_ten_second_handling": "five fresh schedule seeds paired within stack",
            "direct_native_handling": (
                "three signed pilot runs per implementation-policy composition; policy is confounded with stack, "
                "and zero background-fetch cells are reported as empirical point boundaries without a finite "
                "cluster-bootstrap interval, causal cache contrast, or equivalence claim"
            ),
        },
        "metric_result": {
            "posterior_odds_identity": "posterior odds / prior odds = q/b for an observed fetch",
            "absolute_difference_insufficiency": (
                "For any fixed 0<epsilon<1, choose b=delta and q=delta+epsilon. Then |q-b|=epsilon, "
                "but as delta tends to zero q/b is unbounded and Pr[E=1|F=1] tends to one for every fixed pi>0."
            ),
            "bounded_background_corollary": "if |q-b|<=epsilon and b>=beta>0, then |q/b-1|<=epsilon/beta",
            "prior_robust_advantage_formula": "max over 0<pi<1 of |Pr[E=1|F=1]-pi| = |sqrt(q/b)-1|/(sqrt(q/b)+1)",
            "consequence": (
                "An absolute q-b equivalence margin is a useful schedule-association endpoint but is not by itself "
                "an unlinkability guarantee. Report q/b (or log(q/b)) and a background-rate or posterior bound as well."
            ),
        },
        "by_interval_seconds_and_stack": {
            f"{value:g}": {stack: summarize_cell(rows[value][stack]) for stack in STACKS}
            for value in INTERVALS
        },
        "paired_two_ten_second_contrasts": {
            stack: paired_two_ten(rows[2.0][stack], rows[10.0][stack]) for stack in STACKS
        },
        "pilot_direct_and_native_cache_composition_decomposition": {
            "cells": pilot_cells,
            "finding": (
                "Across the SpruceID-direct and Procivis-300-second-cache compositions, observed presentation "
                "exposure differs from 36/36 to 3/36, but neither creates background cover: every observed pilot "
                "fetch remains presentation-specific at the empirical point, while revoked rejection differs from "
                "12/12 to 0/12. Exposure frequency, conditional fetch informativeness, and freshness are therefore "
                "distinct endpoints; the cross-stack contrast does not identify a causal cache effect."
            ),
            "margin_warning": (
                "The native-cache point q-b=3/36 is inside +/-0.10, yet b=0 makes its empirical fetch likelihood "
                "ratio infinite. With only three clusters and policy confounded with implementation, this is a "
                "mechanism illustration, not an equivalence result or causal policy comparison."
            ),
            "raw_analysis_inputs": pilot_raw_inputs,
        },
        "observer_mapping": (
            "q and b use origin-confirmed fetch-in-window labels. The frozen issuer-path TLS localiser matched every "
            "scheduled fetch in these admitted cells, so the observed fetch set is also available to that passive view."
        ),
        "inputs": {
            "pilot_result": {"path": str(args.pilot_result), "sha256": sha256(args.pilot_result)},
            "primary_result": {"path": str(args.primary_result), "sha256": sha256(args.primary_result)},
            "interval_result": {"path": str(args.interval_result), "sha256": sha256(args.interval_result)},
        },
        "source_sha256": {"analyzer": sha256(Path(__file__))},
        "claim_boundary": (
            "Post-result secondary analysis of already admitted controlled-localhost pilot and scheduled-policy runs. "
            "It exposes a metric boundary and quantifies direct/native pilot plus 2/5/10-second scheduled cells; it "
            "does not replace the preregistered "
            "five-second TOST, turn five-run extension cells into equivalence tests, establish product defaults, or "
            "support a causal direct-versus-cache effect, deployed-network result, or general VC-unlinkability claim."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
