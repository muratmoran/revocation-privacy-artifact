# Randomized SpruceID DID pilot and EDC registry control

## SpruceID wall-clock workload

The pilot used 12 matched runs, with 72 presentation windows and 72 empty windows per arm. Window order, timer phase, and arm order were drawn before execution. Each window was 125 ms, and the cache TTL and refresh period were both 375 ms. A concurrent timer performed scheduled refresh in the verifier process. The holder key and signed status list stayed local in all arms. All 216 presentations verified. The origin recorded no requests outside the measured intervals after bootstrap. [Pilot plan](../reports/did-wall-clock-pilot-plan.md) · [Inputs](did-wall-clock-pilot-inputs.json) · [Raw results](spruceid-did-wall-clock-pilot.json) · [Analysis](did-wall-clock-pilot-summary.json)

| DID document policy | Presentation windows with a GET | Empty windows with a GET | Total measured GETs |
| --- | ---: | ---: | ---: |
| Direct | 72/72 | 0/72 | 72 |
| Cache on miss or expiry | 33/72 | 0/72 | 33 |
| Scheduled refresh | 26/72 | 22/72 | 48 |

Direct GETs occupied 36 of 36 status windows and 36 of 36 no-status windows. Cache-on-miss GETs occupied 14 and 19 of those windows respectively. Scheduled refresh occupied 10 and 16. The scheduled arm also made 12 bootstrap reads before the measured intervals. During measurement all 48 scheduled reads came from timer refresh and **zero came from proof verification**.

The scheduled likelihood ratio was **1.18**, with a descriptive run-bootstrap 95% interval of **0.78–2.00**. The presentation-minus-empty difference was **5.6 percentage points**, with a descriptive 95% interval of **−8.3 to 22.2 points**. All 10,000 draws yielded a defined ratio. The other arms had zero observed empty-window GETs, making their empirical ratios undefined. These exploratory results establish proof-path decoupling for the tested configuration and leave the equivalence margin to an independent confirmatory study.

## Matched key removal and availability

In a separate logical-window control, all three policies saw the same old key initially. At window 1 the issuer removed it and published a new key under a distinct verification-method ID. Both keys were probed at windows 0, 1, 2, and 3 using freshly signed presentations. The TTL and scheduled interval were three logical windows from the initial load. [Key-removal trace](spruceid-did-wall-clock-pilot.json)

| Policy | First tested rejection of the removed key | Post-removal old-key proofs accepted | Post-removal new-key proofs rejected |
| --- | ---: | ---: | ---: |
| Direct | Window 1 | 0/3 | 0/3 |
| Cache on miss or expiry | Window 3 | 2/3 | 2/3 |
| Scheduled refresh | Window 3 | 2/3 | 2/3 |

The new-key rejection is an availability cost for both reuse policies. Publishing the new key ahead of the signing switch can let scheduled and cached copies learn it before the first new-key credential. Keeping the previous key during ordinary rotation has different security consequences from removing a compromised key. The age limit and recovery results from the earlier scheduled outage control describe the case where refreshing fails. [Microsoft rotation guidance](https://learn.microsoft.com/en-us/entra/verified-id/how-to-rotate-keys) · [Scheduled outage control](did-document-policies.md#key-removal-and-an-unavailable-origin)

## EDC native DID registry

The pinned EDC VCDM 2.0 JOSE verifier validated an outer presentation signature and its embedded credential signature on each of three distinct fixtures. The holder key was local. The issuer used the native public-key resolver, DID cache registry, and Web DID implementation. The HTTP client served a fixture response in memory and counted calls at its boundary. Moving the registry clock past the configured 60-second cache lifetime caused a miss on the next proof. Its read count remained unchanged during the idle expiry step. The pinned runtime default is five minutes, configured in `IdentityDidCoreExtension` under `edc.did.resolver.cache.expiry` in milliseconds. The EDC component control used 60 s, and the SpruceID wall-clock cache arm used 375 ms. Both were test settings. [Pinned EDC setting](https://github.com/eclipse-edc/Connector/blob/311eb8621ea1a0c7b71fb18d978f73ab8fc412d6/extensions/common/iam/decentralized-identity/identity-did-core/src/main/java/org/eclipse/edc/iam/did/IdentityDidCoreExtension.java#L37)

| Presentation proof check | Cumulative issuer-document reads |
| --- | ---: |
| Cold, status-bearing | 1 |
| Warm, no status | 1 |
| Expired document, no status | 2 |

This is component evidence for a native EDC cache-on-miss path. It covers JOSE proof verification through the registry with in-memory HTTP, separate from the EDC status-check control. The named-HTTPS and shared-host arms remain pending. [EDC source and commands](../controls/README.md#reproduce-the-edc-native-did-registry-control) · [EDC result](edc-did-registry-control.json)
