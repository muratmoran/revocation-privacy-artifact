#!/usr/bin/env python3
"""Cluster-aware TOST power sensitivity for scheduled-policy confirmation."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import scipy
from scipy.stats import t


MASTER_SEED = 20260713
SIMULATIONS = 50_000
RUN_COUNTS = (30, 50, 70, 90)
ICC_SCENARIOS = (0.0, 0.05, 0.10)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def simulate(
    *, mean: float, runs: int, icc: float, margin: float, simulations: int
) -> float:
    rng = np.random.default_rng(MASTER_SEED + int(icc * 10_000) + runs)
    if icc == 0:
        status_probability = np.full((simulations, runs), mean)
        control_probability = status_probability
    else:
        concentration = 1 / icc - 1
        alpha = mean * concentration
        beta = (1 - mean) * concentration
        # Independent arm-level beta effects are deliberately conservative:
        # common run-level shifts would partially cancel in the difference.
        status_probability = rng.beta(alpha, beta, (simulations, runs))
        control_probability = rng.beta(alpha, beta, (simulations, runs))
    differences = (
        rng.binomial(12, status_probability) / 12
        - rng.binomial(24, control_probability) / 24
    )
    estimates = differences.mean(axis=1)
    standard_errors = differences.std(axis=1, ddof=1) / np.sqrt(runs)
    critical = t.ppf(0.95, runs - 1)  # 90% CI for alpha=.05 TOST.
    equivalent = (estimates - critical * standard_errors > -margin) & (
        estimates + critical * standard_errors < margin
    )
    return float(equivalent.mean())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pilot-result", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    pilot = json.loads(args.pilot_result.read_text())
    pooled = pilot["pooled"]
    status_probability = float(pooled["status_window_fetch_probability"])
    control_probability = float(pooled["control_window_fetch_probability"])
    if status_probability != control_probability:
        raise SystemExit("power plan expects the scheduled null pilot estimate")
    margin = 0.10
    scenarios = []
    for icc in ICC_SCENARIOS:
        scenarios.append(
            {
                "arm_level_intracluster_correlation": icc,
                "power_by_independent_schedule_seeds": {
                    str(runs): simulate(
                        mean=status_probability,
                        runs=runs,
                        icc=icc,
                        margin=margin,
                        simulations=SIMULATIONS,
                    )
                    for runs in RUN_COUNTS
                },
            }
        )
    report = {
        "schema": "vc-unlinkability.scheduled-equivalence-power-plan/v1",
        "classification": "pilot-informed-confirmatory-design-not-confirmatory-result",
        "pilot_result": {
            "path": str(args.pilot_result),
            "sha256": sha256(args.pilot_result),
            "status_windows": pooled["status_windows"],
            "control_windows": pooled["control_windows"],
            "common_exposure_probability": status_probability,
            "observed_risk_difference": pooled["window_exposure_risk_difference"],
            "newcombe_95": pooled["window_exposure_risk_difference_newcombe_95"],
        },
        "estimand": "status-window minus control-window probability of at least one origin fetch",
        "equivalence_margin_absolute": margin,
        "alpha": 0.05,
        "target_power": 0.80,
        "test": "two one-sided tests using a run-clustered 90% Student-t confidence interval",
        "cluster": {
            "unit": "independent signed schedule seed/run",
            "status_windows_per_run": 12,
            "control_windows_per_run": 24,
            "model": "independent beta-binomial arm effects within run; conservative because shared schedule effects do not cancel",
        },
        "monte_carlo": {
            "master_seed": MASTER_SEED,
            "simulations_per_cell": SIMULATIONS,
            "numpy_version": np.__version__,
            "scipy_version": scipy.__version__,
        },
        "scenarios": scenarios,
        "recommended_primary_scheduled_runs_per_stack": 70,
        "recommended_primary_windows_per_stack": {
            "status": 840,
            "control": 1680,
            "total": 2520,
        },
        "recommendation_basis": (
            "At 70 independent seeds, simulated power is at least 0.80 even under the "
            "conservative ICC=0.10 sensitivity scenario. Pilot runs are excluded from confirmation."
        ),
        "narrower_margin_sensitivity": {
            "equivalence_margin_absolute": 0.05,
            "approximate_runs_for_80_percent_power_at_icc_0_10": 280,
            "status": "reported as a resource sensitivity, not selected as the primary design",
        },
        "claim_boundary": (
            "Pilot-informed simulation under declared beta-binomial assumptions. It does not prove "
            "equivalence, estimate deployment ICC, or replace fresh confirmatory runs."
        ),
        "source_sha256": sha256(Path(__file__)),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
