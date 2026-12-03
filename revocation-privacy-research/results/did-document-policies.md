# DID document retrieval policies in SpruceID

The 2 December 2026 exploratory control compared direct resolution, cache-on-miss, and scheduled refresh using the same twelve windows and the same six synthetic presentations in each arm. Three presentations carried status and three omitted it. Six windows were empty. The stock SSI `did:web` resolver acquired the issuer document from a server bound to loopback. The cache and scheduled policies were research wrappers around that same resolver. Each verifier started with a cold document cache. Holder proofs resolved locally, and the status-bearing checks reused a preloaded, verified status list. [Test source](../controls/did_document_policies.rs) · [Reproduction commands](../controls/README.md#reproduce-the-did-document-policy-control) · [Machine-readable results](spruceid-did-document-policies.json)

## Matched workload

All six presentations verified in every arm. The cache TTL and the scheduled refresh period were each three logical windows. The refresh driver ran at windows 0, 3, 6, and 9, before processing the presentation if one was present. The scheduled resolver read a local copy during verification, with an explicit maximum age of six windows and no synchronous refresh on expiry.

| DID document policy | Presentation windows with a GET | Empty windows with a GET | Total GETs |
| --- | ---: | ---: | ---: |
| Direct | 6/6 | 0/6 | 6 |
| Cache on miss or expiry | 3/6 | 0/6 | 3 |
| Scheduled refresh | 2/6 | 2/6 | 4 |

Each scheduled GET came from the refresh step. Proof verification contributed zero additional issuer-document requests in that arm. The equal GET fractions describe a workload with two scheduled ticks deliberately placed in each class. The two on-demand arms had zero observed GETs in empty windows, so neither has a finite empirical ratio. The test of interest for decoupling checks that processing presentations adds zero origin requests to the fixed schedule. The driver used logical windows in one process. [Randomized wall-clock follow-up](did-wall-clock-pilot.md#spruceid-wall-clock-workload)

## Key removal and an unavailable origin

The control removed the old public key from the origin's DID document at window 1 and published a new key under a distinct method ID. The verifier still accepted an old-key proof at window 1 and rejected the new-key proof. At the successful scheduled refresh in window 3 those decisions reversed. This measures delayed recognition of key removal. A rotation that retains both public keys authorizes a different outcome. [Microsoft's key rotation documentation](https://learn.microsoft.com/en-us/entra/verified-id/how-to-rotate-keys)

| Window | Origin or refresh event | Old-key proof | New-key proof |
| ---: | --- | --- | --- |
| 0 | Initial copy loaded | Accepted | Rejected |
| 1 | Old key removed at origin | Accepted | Rejected |
| 3 | Refreshed successfully | Rejected | Accepted |
| 6 | Refresh failed with HTTP 503 | Rejected | Accepted |
| 9 | Refresh failed and the copy reached the age limit | Rejected | Rejected |
| 12 | Refresh succeeded after recovery | Rejected | Accepted |

The freshness limit measures age from the last successful refresh. No presentation triggered a fallback read during the outage. The control reports the tested logical windows. The wall-clock duration of stale acceptance depends on the refresh interval, the timing of key removal, and whether the next refresh succeeds.

## Deployment relevance and remaining measurements

Microsoft Entra Verified ID is a documented deployment example. Microsoft reports retiring the option to select ION and lists `did:web` as the available trust system. Its website registration flow uses an issuer-hosted DID document for public keys used in issuance and presentation. The documentation describes the service's supported trust system and registration flow. Verifier-side cache behavior and wider adoption rates remain outside the evidence collected here. [Microsoft release notes](https://learn.microsoft.com/en-us/entra/verified-id/whats-new#december-2023) · [Website registration](https://learn.microsoft.com/en-us/entra/verified-id/how-to-register-didwebsite)

The host that serves both resources can distinguish DID-document and status-list requests by path. A later named-HTTPS fixture compares shared and separate origins. This control used one HTTP endpoint and held the status list local. The cache arm here is a wrapper around SSI. The EDC follow-up exercised the native cache registry during presentation proof verification. [Named-HTTPS fixture results](did-named-https-control.md) · [EDC registry control](did-wall-clock-pilot.md#edc-native-did-registry)
