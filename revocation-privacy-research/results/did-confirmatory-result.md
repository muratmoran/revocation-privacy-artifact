# SpruceID D5 confirmatory result

The scheduled resolver met both prespecified criteria in the controlled SpruceID loopback configuration. Across all 90 fresh matched runs, proof verification triggered zero issuer DID document GETs in the scheduled arm. Both likelihood-ratio intervals lay strictly inside the frozen 0.80–1.25 margin. All 3,240 presentation proofs completed in their assigned windows. [Frozen protocol](../reports/did-confirmatory-protocol.md) · [Freeze manifest](did-confirmatory-freeze.json) · [Analysis summary](did-confirmatory-summary.json) · [Raw trace](did-confirmatory-run.log)

## Measured workload

The origin logged requests in 125 ms windows. Each arm had 1,080 presentation windows and 1,080 empty windows. The refresh period was 250 ms, with a randomized phase per matched run. Holder keys and the signed status list were local throughout. The scheduled resolver used a 500 ms age limit and loaded one bootstrap copy per run before measurement. The 12 earlier pilot runs and the three cadence dry runs were excluded. [Frozen inputs](did-confirmatory-inputs.json) · [Dry-run summary](did-confirmation-dry-summary.json)

| DID document policy | Presentation windows with a GET | Empty windows with a GET | Measured GETs | Proof-triggered GETs |
| --- | ---: | ---: | ---: | ---: |
| Direct | 1,080/1,080 | 0/1,080 | 1,080 | 1,080 |
| Cache on miss or expiry | 606/1,080 | 0/1,080 | 606 | 606 |
| Scheduled refresh | 532/1,080 | 548/1,080 | 1,080 | 0 |

Every measured scheduled GET matched a timer refresh. The 90 bootstrap reads are outside the table. No measured request arrived outside its arm's observation interval. The longest scheduled timer delay was 32.0 ms. For the status-bearing and no-status subsets respectively, GETs occupied 540 and 540 windows under direct resolution, 327 and 279 under caching, and 260 and 272 under scheduled refresh.

## Confirmatory endpoints

| Issuer-origin observation | Scheduled likelihood ratio | 90% run-clustered interval | Equivalent within 0.80–1.25 |
| --- | ---: | ---: | --- |
| At least one GET | 0.971 | 0.899–1.048 | Yes |
| No GET | 1.030 | 0.954–1.112 | Yes |

The scheduled fractions were `q = 49.26%` and `b = 50.74%`. Their difference was −1.48 percentage points. This supports the proposed 5.57 percentage point maximum posterior-shift bound for the defined binary origin observation at the tested cadence. A separate named-HTTPS control verified the two hosting profiles at the origin. The encrypted network-observer endpoint remains unmeasured. The earlier key-removal and outage checks describe freshness and availability under the separate lifecycle fixtures. [Margin rationale](../reports/did-confirmatory-design.md) · [Named HTTPS control](did-named-https-control.md) · [Key removal](did-wall-clock-pilot.md#matched-key-removal-and-availability) · [Scheduled outage](did-document-policies.md#key-removal-and-an-unavailable-origin) · [Reproduction commands](../controls/README.md#reproduce-the-frozen-d5-workload)
