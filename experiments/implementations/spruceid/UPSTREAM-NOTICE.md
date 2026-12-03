# Upstream fixture notice

The following test material comes from SpruceID's `ssi` repository at commit
`89630368438c81b55335362b21621d3aadd48d93`, licensed Apache-2.0:

- `fixtures/status-list-credential.jsonld`, from
  `crates/status/examples/files/local-status-list-credential.jsonld`;
- `fixtures/test-secret-key.jwk`, from
  `crates/status/examples/files/secret-key.jwk`;
- `fixtures/holder-secret-key.jwk`, from
  `tests/secp256r1-2021-03-18.json`.

Upstream repository: <https://github.com/spruceid/ssi>

Upstream license: <https://github.com/spruceid/ssi/blob/89630368438c81b55335362b21621d3aadd48d93/LICENSE>

The two `credential-*.jsonld` files are generated locally by
`src/bin/generate_fixture.rs` from fixed data and that upstream test key. They
exist only to exercise the pinned status-list verifier against indices 1 and 3.

Fixture SHA-256 values:

```text
8e3f85836aadc4d76e214fec04a10f2a885193d6173a058fab1431ad8752bbc4  credential-revoked-index-3.jsonld
82c6bba3a1deed3faf566532df28b01f99c81581d91d0ef7e0097e521240e798  credential-valid-index-1.jsonld
6b5946f8c421cdb9e8f7af7ee63666158641e74105b8237028188c5ae58f58c3  status-list-credential.jsonld
782559b41c8e3688037202620fcb46ce5ff29da44e5c2a3a50764304542f8da5  test-secret-key.jwk
b684418e8b383635d17e98603a69308f933a621df45d77531e8089167ef492b5  holder-secret-key.jwk
```
