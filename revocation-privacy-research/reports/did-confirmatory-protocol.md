# SpruceID D5 confirmatory protocol

This protocol tests scheduled DID document resolution against an issuer-origin observation in the pinned SpruceID SSI implementation. The endpoint is whether the loopback origin receives at least one issuer DID document GET during a single 125 ms window. The two classes are any presentation and an empty window. Counts within a window, cross-window sequences, and encrypted network observations are outside this endpoint. [Power and design rationale](did-confirmatory-design.md)

## Workload and arms

- Use 90 independently randomized, sequential matched runs. Each run contains 24 contiguous windows with six status-bearing presentations, six no-status presentations, and twelve empty windows. Randomly shuffle labels, draw an independent integer timer phase uniformly from 0 to 249 ms, and randomly shuffle arm order. Match signed presentations and window assignments across arms. The saved schedule is the run list. The 12 previous pilot runs and the three engineering dry runs are excluded.
- Use 125 ms windows, a 250 ms refresh period, and a 15 ms presentation submission offset. Assign an origin arrival to the half-open interval containing its monotonic timestamp. Record origin GET arrivals, timer starts, and proof completions. Account separately for any timer GET outside the observation interval. Keep a local holder key and load the verified signed status list before measurement in every arm.
- Run stock `did:web` directly, through a cold cache-on-miss wrapper with a 250 ms lifetime, and through a scheduled-only wrapper. The scheduled wrapper loads one bootstrap copy before the measured interval and enforces a 500 ms maximum age since the last successful load. Its timer runs concurrently with verification. Measure bootstrap reads separately. Use a fresh resolver per arm. The synthetic issuer and its static document are local to the run process.

## Execution and mechanism criteria

- Each planned arm must complete all 12 proof checks within their assigned windows, retain the expected start and completion records, and reconcile the exact origin GET count with timer and proof-path counts. All 90 matched sets must complete. Retain incomplete or failed execution records in the raw trace. The primary analysis requires the complete frozen schedule. There are no replacement runs or early stopping for efficacy.
- Require zero proof-triggered issuer-document GETs in every scheduled arm and reconcile the origin count with the 12 scheduled refresh starts per arm. A proof-triggered GET fails the mechanism criterion. Keep this criterion separate from the interval comparison.

## Primary analysis

Pool `q`, the probability of a GET in a presentation window, and `b`, the probability of a GET in an empty window, over scheduled runs. Compute the GET likelihood ratio `q/b` and the no-GET ratio `(1−q)/(1−b)`. For each, construct a run-clustered 90% Student-t interval on the log scale with 89 degrees of freedom. Use the sample standard deviation of the paired run contributions divided by the square root of 90. For GET the contribution from run `i` is `q_i/q − b_i/b`. For no GET replace the class fractions and pooled probabilities by their complements.

Declare equivalence only when both intervals are strictly inside `±log(1.25)`, corresponding to ratios between 0.80 and 1.25. A degenerate endpoint cannot pass. This joint rule requires both component TOSTs at one-sided alpha 0.05 to pass. Use the hard mechanism criterion together with this statistical rule for the confirmatory conclusion. Report `q−b`, requests by presentation subtype, and descriptive direct and cached arm counts as secondary outcomes.

The freeze manifest records SHA-256 hashes for this protocol, the workload inputs, the verified dry run, the sources, and the adapter lockfile before the confirmatory execution starts. [Mechanism and randomization pilot](../results/did-wall-clock-pilot.md)
