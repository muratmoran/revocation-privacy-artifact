#!/usr/bin/env python3
"""Power plan for prospective three-stack presentation-inference replication."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import scipy
from scipy.stats import t


MASTER_SEED = 20260715
SIMULATIONS = 200_000
RUN_COUNTS = (8, 10, 12, 15)
PRESENTATIONS_PER_RUN = 12
PLANNING_RECALL = 0.15
REPLICATION_BOUND = 0.30
ICC = 0.10


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def simulate(runs: int, recall: float) -> float:
    rng = np.random.default_rng(MASTER_SEED + runs * 1000 + int(recall * 1000))
    concentration = 1 / ICC - 1
    probability = rng.beta(
        recall * concentration,
        (1 - recall) * concentration,
        (SIMULATIONS, runs),
    )
    per_run = rng.binomial(PRESENTATIONS_PER_RUN, probability) / PRESENTATIONS_PER_RUN
    estimate = per_run.mean(axis=1)
    standard_error = per_run.std(axis=1, ddof=1) / np.sqrt(runs)
    upper = estimate + float(t.ppf(0.975, runs - 1)) * standard_error
    return float((upper < REPLICATION_BOUND).mean())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixed-reference-result", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reference = json.loads(args.fixed_reference_result.read_text())
    observed = max(
        float(reference["by_stack"][stack]["status_presentation_inference"]["recall"])
        for stack in ("edc", "spruceid", "procivis")
    )
    if abs(observed - PLANNING_RECALL) > 1e-12:
        raise SystemExit("unexpected fixed-reference presentation-recall basis")
    scenarios = {
        str(runs): {
            "power_at_planning_recall_0_15": simulate(runs, PLANNING_RECALL),
            "false_declaration_probability_at_boundary_0_30": simulate(
                runs, REPLICATION_BOUND
            ),
        }
        for runs in RUN_COUNTS
    }
    selected = 12
    if scenarios[str(selected)]["power_at_planning_recall_0_15"] < 0.80:
        raise SystemExit("selected run count does not reach target simulated power")
    if scenarios[str(selected)]["false_declaration_probability_at_boundary_0_30"] > 0.05:
        raise SystemExit("selected run count exceeds simulated boundary error target")
    report = {
        "schema": "vc-unlinkability.prospective-cross-stack-presentation-power/v1",
        "classification": "fixed-reference-informed-prospective-replication-power-plan-not-result",
        "planning_question": (
            "Can a fresh independent-seed replication on every stack bound the recall of "
            "presentation inference from localised scheduled TLS events below 0.30?"
        ),
        "primary_endpoint": (
            "per-stack mean run-level status-presentation inference recall; success requires "
            "the upper endpoint of a two-sided run-clustered 95% Student-t interval to be below 0.30"
        ),
        "family_decision": (
            "intersection rule: EDC, SpruceID, and Procivis must each pass; no stack may be "
            "substituted or pooled to rescue a failure"
        ),
        "target_power_per_stack": 0.80,
        "replication_bound": REPLICATION_BOUND,
        "planning_alternative_recall": PLANNING_RECALL,
        "planning_model": {
            "status_presentations_per_run": PRESENTATIONS_PER_RUN,
            "beta_binomial_intracluster_correlation": ICC,
            "independent_unit": "fresh signed schedule seed/run",
            "limitation": (
                "The beta-binomial model is a resource calculation informed by the prior "
                "fixed-reference result, not a guarantee of achieved power or deployment behavior."
            ),
        },
        "monte_carlo": {
            "master_seed": MASTER_SEED,
            "simulations_per_cell": SIMULATIONS,
            "numpy_version": np.__version__,
            "scipy_version": scipy.__version__,
            "scenarios": scenarios,
        },
        "selected_independent_runs_per_stack": selected,
        "selected_total_stack_runs": selected * 3,
        "selected_total_windows": selected * 3 * 36,
        "selection_basis": (
            "Twelve independent runs per stack exceed 0.80 simulated power at recall 0.15 "
            "and keep simulated declaration probability below 0.05 at the 0.30 boundary."
        ),
        "fixed_reference_basis": {
            "path": str(args.fixed_reference_result),
            "sha256": sha256(args.fixed_reference_result),
            "maximum_observed_stack_recall": observed,
            "role": "planning input only; none of its runs enter the prospective result",
        },
        "source_sha256": sha256(Path(__file__)),
        "claim_boundary": (
            "This selects resources for a controlled-localhost prospective replication. "
            "It is not evidence of privacy, product defaults, packet-loss robustness, "
            "Internet/mobile behavior, global-observer protection, or general unlinkability."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
