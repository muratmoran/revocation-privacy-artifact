# D5 named HTTPS conformance control

All eight synthetic presentations verified through native SpruceID SSI proof checking against HTTPS fixtures. The Rust client used Reqwest 0.13.4 and Rustls 0.23.41 with an explicit fixture-only CA. It mapped the two test hostnames to ephemeral loopback sockets and retained hostname and certificate validation. The client rejected the server certificate when configured with an unrelated CA and when given a mismatched hostname. Neither negative control reached the HTTP handler. Every successful request used TLS 1.3. [Raw result](spruceid-named-https-control.json) · [Reproduction commands](../controls/README.md#reproduce-the-named-https-control)

## Shared and separate origins

The issuer document was served at `/issuer/did.json`. The signed status-list URL was `/status/1` on the issuer origin for the shared profile and on a second origin for the separate profile. The second origin used its own hostname, certificate, and listener. The verifier loaded and validated the list before processing presentations and used local holder keys in both profiles.

| Profile | Origin serving the status list | Origin serving the DID document | DID GETs during two on-demand proofs | DID GETs during two prefetched proofs |
| --- | --- | --- | ---: | ---: |
| Shared | `issuer.fixture.invalid` | `issuer.fixture.invalid` | 2 | 0 |
| Separate | `status.fixture.invalid` | `issuer.fixture.invalid` | 2 | 0 |

The on-demand proofs included one status-bearing presentation and one no-status presentation in each profile. Each made one GET to the issuer document. The prefetched resolver made one DID GET per profile before proof verification and served subsequent proof reads from memory. In the shared profile, the origin's HTTP logs distinguished the two resources by path. In the separate profile, the status origin received only the list fetch. The recorded response bodies were 540 bytes for the DID document and 1,362 bytes for the status list in this run. These are HTTP body sizes at the serving application.

## Scope

The test used a fixture-only `DIDResolver` adapter to insert the TLS roots and hostname mapping. The unmodified stock `DIDWeb` client still needs an isolated trust setup for a named-HTTPS run. This control measured proof success, TLS rejection, and HTTP paths visible to the serving origins. Passive network observations and timing equivalence over HTTPS remain unmeasured. The 90-run confirmatory result concerns the separate loopback HTTP workload. [Confirmatory result](did-confirmatory-result.md)
