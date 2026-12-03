"""Generate and audit the isolated D5 cadence and confirmatory workloads."""

import argparse
import hashlib
import json
import math
import random
from collections import Counter
from pathlib import Path


POLICIES = ('direct', 'cache', 'scheduled')
WINDOW_LABELS = ('status', 'no-status', 'empty')
TRACE_PREFIX = 'D5_EVIDENCE='


def make_plan(study, seed):
    rng = random.Random(seed)
    dry_phases = (0, 125, 249)
    runs = []
    for number in range(len(dry_phases) if study == 'dry-run' else 90):
        windows = ['status'] * 6 + ['no-status'] * 6 + ['empty'] * 12
        order = list(POLICIES)
        rng.shuffle(windows)
        phase = dry_phases[number] if study == 'dry-run' else rng.randrange(250)
        rng.shuffle(order)
        runs.append({'run': number, 'windows': windows, 'phase_ms': phase, 'order': order})
    return {'study': study, 'seed': seed, 'window_ms': 125, 'period_ms': 250,
            'presentation_offset_ms': 15, 'runs': runs}


def check(condition, description):
    if not condition:
        raise ValueError(description)


def read_trace(path):
    return [json.loads(line[len(TRACE_PREFIX):]) for line in path.read_text().splitlines()
            if line.startswith(TRACE_PREFIX)]


def validate_trace(plan, trace):
    check(bool(trace), 'the trace is empty')
    runs = plan['runs']
    check(trace[0] == {'type': 'start', 'study': plan['study'], 'seed': plan['seed'],
                       'planned_runs': len(runs)}, 'start marker does not match the plan')
    check(trace[-1] == {'type': 'complete', 'runs': len(runs)}, 'missing completion marker')
    items = trace[1:-1]
    check(len(items) == len(runs) * len(POLICIES) * 2, 'unexpected number of arm records')
    expected = ((run, policy) for run in runs for policy in run['order'])
    for (run, policy), (start, finish) in zip(expected, zip(items[::2], items[1::2])):
        label = f"run {run['run']} {policy}"
        check(start == {'type': 'arm_start', 'run': run['run'], 'policy': policy},
              f'{label}: unexpected start marker')
        check(finish['type'] == 'arm_complete' and finish['run'] == run['run'],
              f'{label}: unexpected completion marker')
        check(finish['arm']['policy'] == policy, f'{label}: wrong policy')
        yield run, policy, finish['arm']


def summarize(plan, trace):
    width = plan['window_ms'] * 1000
    period = plan['period_ms'] * 1000
    offset = plan['presentation_offset_ms'] * 1000
    counts = {policy: Counter() for policy in POLICIES}
    pairs = []
    for run, policy, arm in validate_trace(plan, trace):
        labels = run['windows']
        end = width * len(labels)
        arrivals = arm['origin_arrival_us']
        refreshes = arm['refresh_start_us']
        completed = arm['proof_completed_us']
        presentation_slots = [index for index, label in enumerate(labels) if label != 'empty']
        label = f"run {run['run']} {policy}"
        check(len(completed) == len(presentation_slots), f'{label}: missing proof outcomes')
        for slot, at in zip(presentation_slots, completed):
            check(slot * width + offset <= at < (slot + 1) * width,
                  f'{label}: proof completion fell outside its assigned interval')
            counts[policy]['max_proof_finish_from_target_us'] = max(
                counts[policy]['max_proof_finish_from_target_us'], at - slot * width - offset)
        check(arrivals == sorted(arrivals), f'{label}: origin trace is out of order')
        check(len(arrivals) == len(refreshes) + arm['proof_path_fetches'],
              f'{label}: source accounting mismatch')
        if policy == 'scheduled':
            check(arm['proof_path_fetches'] == 0, f'{label}: mechanism failure, proof path triggered a GET')
            phase = run['phase_ms'] * 1000
            targets = list(range(phase, end, period))
            check(len(targets) == len(refreshes), f'{label}: timer trace incomplete')
            check(all(start >= target - 1000 and arrival >= start
                      for target, start, arrival in zip(targets, refreshes, arrivals)),
                  f'{label}: timer trace cannot account for origin arrivals')
            counts[policy]['max_timer_lateness_us'] = max(
                counts[policy]['max_timer_lateness_us'],
                max(start - target for start, target in zip(refreshes, targets)))
        else:
            check(not refreshes, f'{label}: unexpected timer refresh')
        check(arm['bootstrap_gets'] == (policy == 'scheduled'), f'{label}: unexpected initialization reads')

        occupied = {arrival // width for arrival in arrivals if 0 <= arrival < end}
        hits = Counter(labels[slot] for slot in occupied)
        if policy == 'scheduled':
            pairs.append((hits['status'] + hits['no-status'], hits['empty']))
        counts[policy].update({f'windows_with_get_{kind}': hits[kind] for kind in WINDOW_LABELS})
        counts[policy].update({
            'proofs_completed': len(completed), 'bootstrap_gets': arm['bootstrap_gets'],
            'proof_path_fetches': arm['proof_path_fetches'], 'timer_gets': len(refreshes),
            'observed_gets': len(arrivals), 'outside_observation_interval': sum(not 0 <= at < end for at in arrivals),
        })
    return {'runs': len(plan['runs']), 'by_policy': counts, 'scheduled_hit_counts_by_run': pairs}


def confirm(summary):
    import numpy as np
    from scipy.stats import t

    from plan_did_equivalence import ALPHA, MARGIN, influence

    runs = summary['runs']
    check(runs == 90, 'the confirmatory workload requires 90 complete matched runs')
    present, empty = np.asarray(summary['scheduled_hit_counts_by_run'], dtype=float).T / 12
    critical = t.ppf(1 - ALPHA, runs - 1)
    outcomes = {}
    for label, groups in [('get', (present, empty)), ('no_get', (1 - present, 1 - empty))]:
        theta, cluster_scores = influence(*groups)
        if not np.isfinite(theta) or not np.all(np.isfinite(cluster_scores)):
            outcomes[label] = {'likelihood_ratio': None, 'ci90': None, 'equivalent': False}
            continue
        width = float(critical * cluster_scores.std(ddof=1) / math.sqrt(runs))
        lower, upper = float(theta) - width, float(theta) + width
        outcomes[label] = {'likelihood_ratio': math.exp(theta), 'ci90': [math.exp(lower), math.exp(upper)],
                           'equivalent': lower > -MARGIN and upper < MARGIN}
    return {'q': float(present.mean()), 'b': float(empty.mean()), 'risk_difference': float((present - empty).mean()),
            'outcomes': outcomes, 'joint_equivalence': all(result['equivalent'] for result in outcomes.values())}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_subparsers(dest='command', required=True)
    generator = command.add_parser('plan')
    generator.add_argument('study', choices=('dry-run', 'confirmatory'))
    generator.add_argument('--seed', type=int, required=True)
    analyzer = command.add_parser('analyze')
    analyzer.add_argument('--plan', type=Path, required=True)
    analyzer.add_argument('--trace', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'plan':
        result = make_plan(args.study, args.seed)
    else:
        plan = json.loads(args.plan.read_text())
        summary = summarize(plan, read_trace(args.trace))
        result = {'study': plan['study'], **summary, 'plan_sha256': digest(args.plan),
                  'trace_sha256': digest(args.trace)}
        if plan['study'] == 'confirmatory':
            result['confirmatory'] = confirm(summary)
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
