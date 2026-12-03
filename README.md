# Verifiable Credential Retrieval Privacy

Replication data and analysis code for controlled studies of issuer-visible requests during verifiable credential verification. The experiments use synthetic credentials, pinned verifier implementations, and controlled origins. The observations distinguish a presence or absence of a request in a defined window from what an observer could infer from an entire traffic trace.

## Replay from retained evidence

For the issuer-key studies, Python 3.12 and its standard library are sufficient.

```sh
python3.12 scripts/verify.py --did-only
```

For all packaged analyses, use the pinned Python 3.12 environment. After installation, replay runs locally from the released files and writes temporary outputs outside the repository.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-reproduction.txt
.venv/bin/python scripts/verify.py
```

The verifier checks the package SHA-256 manifest, replays the analyses, and compares generated results with the release summaries. [Running fresh verifier controls](revocation-privacy-research/controls/README.md) describes the separate native execution setup.

## Find the evidence

| Experiment | Data and results |
| --- | --- |
| SpruceID key resolution (D5) | [Frozen protocol](revocation-privacy-research/reports/did-confirmatory-protocol.md), [run-level schedules](revocation-privacy-research/results/did-confirmatory-inputs.json), [origin and proof trace](revocation-privacy-research/results/did-confirmatory-run.log), [summary](revocation-privacy-research/results/did-confirmatory-summary.json) |
| Native EDC key resolution | [Protocol](revocation-privacy-research/reports/edc-did-window-replication.md), [window trace](revocation-privacy-research/results/edc-did-window-trace.jsonl), [summary](revocation-privacy-research/results/edc-did-window-summary.json) |
| Signed fields affecting status-list reuse (D1) | [SpruceID control](revocation-privacy-research/results/spruceid-native-controls.json), [EDC control](revocation-privacy-research/results/edc-expiry-cache.json), [control notes](revocation-privacy-research/results/persistent-verifier-controls.md) |
| Key removal, outages, and named HTTPS | [Policy control](revocation-privacy-research/results/did-document-policies.md), [wall-clock key removal](revocation-privacy-research/results/did-wall-clock-pilot.md), [fixture HTTPS](revocation-privacy-research/results/did-named-https-control.md) |
| Five-second status-list scheduling | [Signed plans](experiments/evidence/scheduled-confirmatory-plan/), [observer inputs and summary](experiments/evidence/scheduled-confirmatory-result/) |
| Status-list caching and freshness | [EDC matched comparison](experiments/evidence/edc-matched-cache-result/summary.json), [cache crossover](experiments/evidence/edc-cache-crossover-result/summary.json), [outage and recovery](experiments/evidence/edc-outage-recovery-result/summary.json) |
| Status-list interval and observer analyses | [Interval sweep](experiments/evidence/scheduled-interval-sweep-result/interval-sweep-summary.json), [likelihood ratios and posterior inference](experiments/evidence/bayesian-event-inference-result/summary.json), [cover traffic and impairment](experiments/evidence/prospective-cross-stack-presentation-causal-result/summary.json) |

The D5 SpruceID confirmatory endpoint is the binary DID-origin observation under the frozen local workload. The EDC replication is descriptive and covers native direct and cached resolution. The key lifecycle and signed-freshness results are controlled component measurements. The named HTTPS control uses a client configured for its local fixture. The encrypted captures concern status-list traffic.

## Evidence provenance

The D5 traces, frozen inputs, and signed analysis plans retain their recorded bytes. This release makes workspace-local path fields portable in selected baseline progress ledgers and cache-crossover analysis metadata. The associated summaries and checksums were regenerated. The scored measurements, decisions, and numerical results are preserved. The bundle retains packet transcripts used for the status-list analyses and the 36 accepted loopback captures required for the cover-traffic replay. Baseline scripts included as signed source dependencies document the acquisition code. The packaged verification command replays the retained evidence. The cover-traffic power plan is retained as a frozen record. Its older planning-reference dataset stays outside this release. Fresh acquisition also depends on native verifier builds and run-specific fixtures.

Cite the release version using [CITATION.cff](CITATION.cff). [License terms](LICENSE) apply to this artifact.
