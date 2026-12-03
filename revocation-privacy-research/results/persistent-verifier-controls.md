# Persistent verifier controls

These controls ran on 2 December 2026 with synthetic fixtures. They are excluded from any confirmatory analysis. [Reproduction commands](../controls/README.md)

## SpruceID · Persistent presentation verification

One process verified four separately signed VCDM 2.0 presentations with distinct challenges. The same native SSI `Cached` provider and `did:jwk` verifier served all four checks. The first status check loaded and verified the signed list. The following status checks used that cached list. The no-status presentation still passed both proof checks and made no status lookup.

| Presentation | Status decision | Cumulative in-memory list reads |
| --- | --- | ---: |
| Cold cache | Active | 1 |
| No status | No status check | 1 |
| Warm cache | Active | 1 |
| Revoked index | Revoked | 1 |

This establishes cache reuse across signed presentations on the offline local-key path. The separate signed `ttl` control establishes the expiry behavior at lookup. [Test source](../controls/persistent_presentation_control.rs) · [Machine-readable result](spruceid-persistent-presentation.json) · [Signed TTL results](native-controls.md)

## SpruceID · Proof resolution by role

The offline control verified two synthetic presentations using a local `did:jwk` resolver. Each presentation made one holder DID resolution call during outer proof verification and one issuer DID resolution call during embedded proof verification. The counts were the same for the status-bearing and no-status fixtures. The control ends at embedded credential proof verification, before any check of the status list. The counts describe local resolver calls. [Test source](../controls/presentation_proof_roles.rs) · [Machine-readable result](spruceid-presentation-proof-roles.json)

## SpruceID · Loopback `did:web` proof verification

One persistent verifier processed two separately signed presentations with distinct challenges. The holder key used `did:jwk`. Both embedded credentials used the same synthetic `did:web` issuer and the `JsonWebSignature2020` suite. The stock SpruceID resolver fetched `/issuer/did.json` over loopback HTTP. The status arm checked the active bit in a signed list verified and loaded before the presentations.

| Presentation | Issuer-document GETs during holder proof | Issuer-document GETs during embedded credential proof | Status |
| --- | ---: | ---: | --- |
| Status-bearing | 0 | 1 | Active |
| No status | 0 | 1 | Absent |

Both proofs passed in each fixture. The control covers the verifier path and path-level request attribution for this loopback configuration. The matched workload, empty-window rates, and named-HTTPS profile remain pending. [Test source](../controls/loopback_web_presentation.rs) · [Machine-readable result](spruceid-loopback-web-presentation.json)

## EDC · Signed validity end

The pinned EDC Bitstring status service used a 60 s verifier cache lifetime in both arms. The initial lists had the same bitstring and JWT envelope claims. Their signed nested `vc.validUntil` values were 3 s and 600 s from fixture creation. A fresh signed replacement was available in both arms before the 3 s boundary. The verifier used the native JWT validator and resolved a fixed fixture public key. An in-memory HTTP client returned the signed responses and counted read requests.

| Observation | Near validity end | Far validity end |
| --- | ---: | ---: |
| Cumulative reads after initial and warm checks | 1 | 1 |
| Cumulative reads at end of idle interval | 1 | 1 |
| Cumulative reads after checks across the 3 s boundary | 2 | 1 |

All seven native status checks succeeded. The near list refreshed on a lookup while the verifier cache lifetime was still in force. The far list remained cached. This exercises the signed validity setting through the native status service. It counts in-memory HTTP client calls at the status-check boundary. [Test source](../controls/EdcExpiryCacheControl.java) · [Machine-readable result](edc-expiry-cache.json) · [Field mapping](edc-expiry-mapping.json)

## Remaining pilot measurements

The follow-up ran a randomized SpruceID workload and exercised EDC's native DID registry during JOSE proof verification. A separate named-HTTPS fixture compares the shared and separate origins. [Randomized workload and EDC control](did-wall-clock-pilot.md) · [Named-HTTPS fixture results](did-named-https-control.md)
