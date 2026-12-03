# SpruceID native component controls

The adapter built from its locked dependencies with Rust and Cargo 1.89.0. All six native component tests passed in the 2 December 2026 rerun, including the new signed-list-to-cache control. The repository's existing HTTP and TLS controls passed in the earlier run. [Test source](../controls/native_controls.rs) · [Reproduction commands](../controls/README.md) · [Component test record](spruceid-native-controls.json)

| Control | Observed result |
| --- | --- |
| D1 · Signed lifetime | The native verifier read the signed 1 s and 30 s lifetimes. It rejected each fixture after the lifetime field was changed in the signed JSON. An omitted Bitstring lifetime decoded to five minutes. |
| D1 · Signed lifetime through an uncapped cache | Both caches read their signed list once on initial lookup. During a two-second wait neither read its source again. The next lookup called the 1 s source a second time and reused the cached 30 s list. The two source-read totals were 2 and 1. Each source read used native signature verification and decoding. |
| D1 · Core cache behavior | Both cache instances reused the initially loaded bit after the source changed. After the wait, a lookup in the cache with a 500 ms verifier cap read the source again and returned the new bit. The uncapped cache retained the original bit. The in-memory source had two reads with the cap and one without it. |
| D1 · Baseline HTTP cache | The stock signed-fixture test made two origin GETs for two uncached checks and one for two cached checks. A separate revoked-credential check made one GET and returned revoked. [HTTP test record](spruceid-cache-http-control.json) |
| D5 · Stock resolver | The native `did:web` resolver read a synthetic DID document from a loopback HTTP fixture. It rejected a documentation-range IPv4 literal before retrieval. |
| Status-list transport | The existing test passed the process-local CA control and rejected both a wrong CA and a hostname mismatch before any status GET. This ran through the status-list client. [TLS test record](spruceid-status-tls-control.json) |

The D1 control connects native signature verification to the cache through an in-memory source. A follow-up control exercised that cache across separately verified presentations. The D5 resolver control used plaintext with a single synthetic DID. [Persistent presentation control](persistent-verifier-controls.md#spruceid--persistent-presentation-verification) · [Named-HTTPS fixture results](did-named-https-control.md)
