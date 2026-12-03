# EDC native DID registry window replication result

All 12 matched sets completed on 2 December 2026. All 288 presentations passed both outer and embedded signature checks in their assigned windows. The scored run completed with an empty standard-error stream. Each observed origin GET fell between the start and completion of a proof in its assigned window, and the origin count reconciled with the native Web DID HTTP calls in every arm. The latest proof completion relative to its window opening was 93.47 ms. [Frozen protocol](../reports/edc-did-window-replication.md) · [Before-run hashes](edc-did-window-freeze.sha256) · [Raw trace](edc-did-window-trace.jsonl) · [Summary](edc-did-window-summary.json)

| Native EDC registry configuration | Status field GET windows | No-status GET windows | All presentation GET windows | Empty GET windows |
| --- | ---: | ---: | ---: | ---: |
| Zero capacity | 72/72 | 72/72 | 144/144 | 0/144 |
| Cache on miss or expiry | 42/72 | 37/72 | 79/144 | 0/144 |

The enabled cache served 65 of 144 proofs without an issuer GET. The separate one-set smoke test was excluded from the counts. The real loopback HTTP origin received calls from EDC's native Web DID resolver via an OkHttp transport. The workload exercised the native JOSE proof path with a local holder key and status fields carried as signed data. It used a 250 ms test cache lifetime, 125 ms scoring windows, and no scheduled arm. This is descriptive window-level evidence for on-demand resolution under this configuration. [Reproduction commands](../controls/README.md#reproduce-the-edc-native-did-registry-window-replication) · [Source](../controls/EdcDidWindowReplication.java) · [Smoke trace](edc-did-window-smoke.jsonl)

The scored trace SHA-256 is `111e58e4f116d42926bb5af85ca684b17d1167bdfb8b938a289a4f61504e9fb6`.
