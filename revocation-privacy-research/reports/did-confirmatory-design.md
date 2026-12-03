# Proposed confirmatory D5 design

Use a likelihood-ratio margin of **0.80–1.25** for the binary observation of whether a window contains an issuer DID document GET. The log margin is ±log(1.25), or ±0.22314. The largest possible change in posterior presentation probability is **5.57 percentage points** across priors when the likelihood ratio lies within that margin. Treat this as a proposed operational tolerance for the issuer-origin view at the declared window width.

## Which observations the margin covers

Let `q` be the fraction of windows with a GET among presentations, and `b` the fraction among empty windows. Seeing a GET yields `q/b`. Seeing no GET yields `(1−q)/(1−b)`. A GET-only margin can support a claim about what seeing a GET reveals. For a claim about the full binary window observation, require both ratios to meet the margin. For example, `q = 0.96` and `b = 0.80` give a GET ratio of 1.20 and a no-GET ratio of 0.20. The absence of a GET could then shift the posterior by up to 38 percentage points. The binary endpoint covers the occurrence of a GET in one window. Request multiplicity, exact arrival times, and sequences of observations would require their own endpoints.

The rough independent-window calculation is correct for GET-only equivalence. At `q = b = p`, the first-order variance of `log(q/b)` is `2(1−p)/(n p)` for `n` windows per class. The variance for the no-GET log ratio is `2p/(n(1−p))`. For 80% power at the null association, a two-sided normal approximation to the acceptance probability uses `z(.95) + z(.90)` and the log margin. At exact fractions the approximate windows per class are as follows. [TOST and confidence-interval equivalence](https://pubmed.ncbi.nlm.nih.gov/3450848/)

| Common probability of a GET | GET-only margin | Both observations |
| ---: | ---: | ---: |
| 1/3 | 688 | 688 |
| 1/2 | 344 | 344 |
| 2/3 | 172 | 688 |
| 4/5 | 86 | 1,376 |

Increasing the ratio of window width to timer period makes the GET endpoint more precise and makes no-GET observations rarer. For both endpoints, plan near `w/T = 0.50`. A uniform phase gives `b ≈ w/T` for ideal periodic refresh with `w < T`. Measured origin arrivals can move across boundaries. Holding the 125 ms pilot window and reducing the period from 375 to 250 ms keeps the observation's temporal resolution and increases the expected refresh traffic by 50%. Treat that cadence as part of the tested configuration.

## Cluster-aware power

The 12-run pilot had `q = 26/72` and `b = 22/72`. Each run had four GET windows split between the two classes, so the two hit fractions had negative covariance across runs. The observed log-ratio design effects were 1.05 for GET and 1.04 for no GET relative to independent windows. Their descriptive 95% run-bootstrap intervals were about 0.23–1.87 and 0.23–1.86, respectively. The pilot gives limited information about clustering at a different timer period and run length. [Pilot](../results/did-wall-clock-pilot.md) · [Power record](../results/did-confirmatory-power.json)

The 10,000-replicate simulations used 12 windows per class per run. The ideal timer model draws a phase to set the number of GET windows and uses the corresponding hypergeometric split under balanced randomization. It preserves the fixed or nearly fixed total of GET windows in each run. Independent beta-binomial class effects at ICC 0.05 and 0.10 were simulated as extra variation scenarios, following the original study's approach in sensitivity analysis. The log-ratio standard error retains the covariance between the two class fractions. [Baseline planner](../../experiments/common/plan_scheduled_equivalence_power.py) · [D5 simulation source](../controls/plan_did_equivalence.py)

**Candidate design**

- Use 90 independent matched runs with 24 windows each, including six status-bearing, six no-status, and twelve empty windows. That gives 1,080 scheduled windows per class. Randomize the assignments, timer phase, and three-arm order for each fresh run. Reuse the same assigned workload across the arms within a run.
- Use a 125 ms window and a 250 ms timer period. Verify the new cadence in an engineering dry run before locking the protocol. Under true no association, the simulation gives joint power of 88.3%, 92.5%, and 87.8% at common GET probabilities of 0.45, 0.50, and 0.55, respectively, in the ICC 0.10 sensitivity model. The ideal timer simulation reaches 80% at 35 runs for `p = 0.50`. The 90-run candidate includes a cushion across the planning range and the two observations.
- At the selected size, the simulated joint pass rate in the tested boundary scenarios ranged from about 0.1% to 5.1%. The Monte Carlo standard error near a 5% pass rate is about 0.2 percentage points. These checks describe the approximation under the simulated workload and cluster variation.

## Proposed confirmation rules

- **Mechanism.** Require zero proof-triggered issuer-document GETs in every scheduled run. Record origin requests and refresh events separately. Count bootstrap reads outside the measured interval. Log any proof-path fetch as a mechanism failure and retain it in the run ledger. Freeze the rules for transport failures, incomplete traces, and timing overruns in advance.
- **Equivalence.** Use the scheduled arm as primary. Pool the class-specific GET fractions across runs and use each paired run's contributions to the log-ratio standard error. Require the run-clustered 90% Student-t interval for each ratio on the log scale to fall strictly inside ±log(1.25). A degenerate ratio cannot pass the joint criterion. Retain `q−b` as a secondary comparison with the original study. Report direct and cache arms as reference measurements.
- **Fresh data.** Exclude the 12 pilot runs and all engineering dry runs. Freeze the sample size, margin, window width, timer period, randomization, and analysis before collecting the independent confirmatory sample. Keep the named-HTTPS shared-versus-separate-host comparison separate because it changes the observer and endpoint.

The candidate concerns issuer-document GETs in the controlled SpruceID configuration. The current EDC evidence establishes native cache-on-miss behavior through an in-memory HTTP boundary. A cross-engine timing comparison would need its own EDC measurements. [EDC component result](../results/did-wall-clock-pilot.md#edc-native-did-registry)
