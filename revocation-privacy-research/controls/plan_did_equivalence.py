"""Power sensitivity for run-clustered DID document likelihood ratios."""

import argparse
import hashlib
import json
import math
from fractions import Fraction
from pathlib import Path

import numpy as np
import scipy
from scipy.stats import norm, t


MARGIN = math.log(1.25)
ALPHA = 0.05
POWER = 0.80
SEED = 20261202
SIMULATIONS = 10_000
WINDOWS_PER_CLASS = 12
RUN_COUNTS = (10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 66, 72, 80, 90, 105, 120, 140, 160, 180)
RATES = tuple(Fraction(value) for value in ('1/3', '9/20', '1/2', '11/20', '2/3', '4/5'))
ICCS = (0.05, 0.10)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def influence(present, empty):
    """Per-run influence for pooled log(q/b), retaining the paired covariance."""
    q = present.mean(axis=-1, keepdims=True)
    b = empty.mean(axis=-1, keepdims=True)
    with np.errstate(divide='ignore', invalid='ignore'):
        return np.log(q / b).squeeze(axis=-1), present / q - empty / b


def supports_equivalence(present, empty, critical):
    estimate, contributions = influence(present, empty)
    se = contributions.std(axis=-1, ddof=1) / math.sqrt(present.shape[-1])
    return np.isfinite(estimate) & np.isfinite(se) & (np.abs(estimate) + critical * se < MARGIN)


def pilot_diagnostics(pilot):
    present, empty = [], []
    for run in pilot['runs']:
        width_us = 125_000
        labels = run['plan']['windows']
        arm = next(arm for arm in run['arms'] if arm['policy'] == 'scheduled')
        slots = {arrival // width_us for arrival in arm['origin_arrival_us'] if 0 <= arrival < len(labels) * width_us}
        present.append(sum(labels[index] != 'empty' for index in slots))
        empty.append(sum(labels[index] == 'empty' for index in slots))
    groups = np.array([present, empty]) / 6
    q, b = groups.mean(axis=1)
    rng = np.random.default_rng(SEED + 1)
    indices = rng.integers(0, len(present), size=(SIMULATIONS, len(present)))
    bootstrap_groups = groups[:, indices]
    diagnostics = []
    for symbol, values, samples in [('get', groups, bootstrap_groups), ('no_get', 1 - groups, 1 - bootstrap_groups)]:
        proportions = values.mean(axis=1)
        independent_variance = ((1 - proportions) / proportions / 6).sum()
        _, cluster_influence = influence(*values)
        simulated_qb = samples.mean(axis=-1)
        reference = ((1 - simulated_qb) / simulated_qb / 6).sum(axis=0)
        _, boot_influence = influence(*samples)
        boot_effect = (boot_influence.var(axis=-1, ddof=1) / reference)
        diagnostics.append({
            'observation': symbol,
            'design_effect_on_log_ratio': float(cluster_influence.var(ddof=1) / independent_variance),
            'descriptive_bootstrap_95': np.quantile(boot_effect[np.isfinite(boot_effect)], [0.025, 0.975]).tolist(),
        })
    return {
        'runs': len(present), 'windows_per_class_per_run': 6,
        'q': float(q), 'b': float(b), 'get_windows_by_run': list(zip(present, empty)),
        'covariance_of_run_proportions': float(np.cov(groups, ddof=1)[0, 1]),
        'design_effect_diagnostics': diagnostics,
    }


def normal_sample_size(rate):
    balanced_cutoff = norm.ppf(1 - ALPHA) + norm.ppf((1 + POWER) / 2)
    positive = 2 * (1 - rate) / rate * (balanced_cutoff / MARGIN) ** 2
    negative = 2 * rate / (1 - rate) * (balanced_cutoff / MARGIN) ** 2
    return {'get_only': math.ceil(positive), 'both_observations': math.ceil(max(positive, negative))}


def periodic_counts(rng, rate, shape):
    """Phase sets the total tick windows; matched labels partition that total."""
    expected_total = 2 * WINDOWS_PER_CLASS * rate
    whole = int(expected_total)
    hits = whole + rng.binomial(1, float(expected_total - whole), size=shape)
    present = rng.hypergeometric(hits, 2 * WINDOWS_PER_CLASS - hits, WINDOWS_PER_CLASS)
    return present, hits - present


def beta_counts(rng, mean, icc, shape):
    concentration = 1 / icc - 1
    rates = rng.beta(mean * concentration, (1 - mean) * concentration, shape)
    return rng.binomial(WINDOWS_PER_CLASS, rates)


def probabilities(present, empty):
    critical = t.ppf(1 - ALPHA, present.shape[-1] - 1)
    get_equivalent = supports_equivalence(present, empty, critical)
    no_get_equivalent = supports_equivalence(1 - present, 1 - empty, critical)
    return {'get_only': float(get_equivalent.mean()), 'both_observations': float((get_equivalent & no_get_equivalent).mean())}


def simulations(rate, model_index, icc=None):
    shapes = SIMULATIONS, max(RUN_COUNTS)
    rng = np.random.default_rng(np.random.SeedSequence([SEED, rate.numerator, rate.denominator, model_index]))
    if icc is None:
        present, empty = periodic_counts(rng, rate, shapes)
    else:
        present = beta_counts(rng, float(rate), icc, shapes)
        empty = beta_counts(rng, float(rate), icc, shapes)
    present, empty = present / WINDOWS_PER_CLASS, empty / WINDOWS_PER_CLASS
    power = {runs: probabilities(present[:, :runs], empty[:, :runs]) for runs in RUN_COUNTS}
    meets_target = {
        metric: next((runs for runs, row in power.items() if row[metric] >= POWER), None)
        for metric in ('get_only', 'both_observations')
    }
    return {'at_true_ratio_one': power, 'first_grid_run_count_at_target': meets_target}


def boundary_sensitivity(runs):
    rng = np.random.default_rng(SEED + 2)
    output = []
    for background in (0.45, 0.5, 0.55):
        for label, present_mean in [('get_boundary', 1.25 * background), ('no_get_boundary', 1 - 0.8 * (1 - background))]:
            row = {'case': label, 'true_q': present_mean, 'true_b': background, 'icc': 0.10}
            present = beta_counts(rng, present_mean, 0.10, (SIMULATIONS, runs)) / WINDOWS_PER_CLASS
            empty = beta_counts(rng, background, 0.10, (SIMULATIONS, runs)) / WINDOWS_PER_CLASS
            row['equivalence_pass_fraction'] = probabilities(present, empty)
            output.append(row)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pilot', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    calculations = []
    for rate in RATES:
        scenarios = {'ideal_periodic': simulations(rate, 0)}
        for index, icc in enumerate(ICCS, start=1):
            scenarios[f'beta_binomial_icc_{icc:.2f}'] = simulations(rate, index, icc)
        calculations.append({
            'common_get_probability': str(rate),
            'normal_independent_windows_per_class': normal_sample_size(float(rate)),
            'scenarios': scenarios,
        })

    # Include a cushion over 80% to avoid choosing from Monte Carlo noise or a single nominal rate.
    planning_rates = {'9/20', '1/2', '11/20'}
    minimum_planning_power = 0.83
    selected_runs = next(
        runs for runs in RUN_COUNTS if all(
            row['scenarios']['beta_binomial_icc_0.10']['at_true_ratio_one'][runs]['both_observations'] >= minimum_planning_power
            for row in calculations if row['common_get_probability'] in planning_rates
        )
    )
    report = {
        'classification': 'planning simulation, not confirmatory evidence',
        'pilot_sha256': sha256(args.pilot), 'source_sha256': sha256(Path(__file__)),
        'pilot': pilot_diagnostics(json.loads(args.pilot.read_text())),
        'margin': {'log_likelihood_ratio': MARGIN, 'likelihood_ratio': [0.8, 1.25],
                   'maximum_posterior_shift': (math.sqrt(1.25) - 1) / (math.sqrt(1.25) + 1)},
        'assumptions': {'simulations_per_cell': SIMULATIONS, 'seed': SEED, 'numpy': np.__version__,
                        'scipy': scipy.__version__, 'alpha_each_tost': ALPHA,
                        'nominal_target_power': POWER, 'windows_per_class_per_run': WINDOWS_PER_CLASS},
        'power_sensitivity': calculations,
        'candidate_design': {'runs': selected_runs, 'window_to_period_ratio': 0.5,
                             'windows_per_class': selected_runs * WINDOWS_PER_CLASS,
                             'planning_rate_range': [0.45, 0.55], 'planning_icc': 0.10,
                             'minimum_simulated_planning_power': minimum_planning_power},
        'selected_size_boundary_sensitivity': boundary_sensitivity(selected_runs),
    }
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
