//! Attributes native SSI proof resolution to fixture roles using local DIDs.

use std::{cell::RefCell, fs, path::PathBuf, process::Command};

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::AnySuite;
use ssi_dids::{resolution, DIDResolver, VerificationMethodDIDResolver, DID, DIDJWK};
use ssi_status::{any::AnyEntrySet, FromBytes};
use ssi_vc::v2::syntax::{JsonCredential, JsonPresentation};

#[derive(Default)]
struct FixtureResolver(RefCell<Vec<String>>);

impl DIDResolver for FixtureResolver {
    async fn resolve_representation<'a>(
        &'a self,
        did: &'a DID,
        options: resolution::Options,
    ) -> Result<resolution::Output<Vec<u8>>, resolution::Error> {
        self.0.borrow_mut().push(did.as_str().into());
        DIDJWK.resolve_representation(did, options).await
    }
}

impl FixtureResolver {
    fn finish_stage(&self, expected_did: &str) -> usize {
        let calls = self.0.take();
        assert!(!calls.is_empty(), "proof verification did not resolve a DID");
        assert!(calls.iter().all(|did| did == expected_did));
        calls.len()
    }
}

fn generate(binary: &str, arguments: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(binary).args(arguments).output()?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

#[tokio::test]
async fn verifies_holder_and_issuer_proofs_with_or_without_credential_status() -> Result<()> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&dir)?;
    let credential_path = dir.join(format!("proof-roles-{}.json", std::process::id()));
    let verifier = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
        FixtureResolver::default(),
    ));
    let resolver = verifier.resolver.resolver();
    let mut observations = Vec::new();

    for (challenge, credential_args, has_status) in [
        ("status", &["0"][..], true),
        ("no-status", &["0", "--omit-status"][..], false),
    ] {
        let credential = generate(env!("CARGO_BIN_EXE_spruceid-fixture-generator"), credential_args)?;
        fs::write(&credential_path, &credential)?;
        let bytes = generate(
            env!("CARGO_BIN_EXE_spruceid-presentation-fixture-generator"),
            &[
                "--credential",
                credential_path.to_str().context("fixture path is not UTF-8")?,
                "--challenge",
                challenge,
                "--domain",
                "https://fixture.invalid/verifier",
                "--created",
                "2026-01-02T00:00:00Z",
            ],
        );
        fs::remove_file(&credential_path)?;
        let bytes = bytes?;
        let presentation =
            ssi_data_integrity::from_json_slice::<JsonPresentation<Value>, AnySuite>(&bytes)?;
        let [holder] = presentation.claims.holders.as_slice() else {
            anyhow::bail!("expected one fixture holder");
        };
        let [embedded] = presentation.claims.verifiable_credentials.as_slice() else {
            anyhow::bail!("expected one embedded credential");
        };
        let holder = holder.id().as_str();
        let issuer = embedded["issuer"].as_str().context("expected an issuer DID")?;
        assert_ne!(holder, issuer);
        assert_eq!(embedded.get("credentialStatus").is_some(), has_status);
        ensure!(presentation.verify(&verifier).await?.is_ok(), "invalid holder proof");
        let holder_calls = resolver.finish_stage(holder);

        let embedded_bytes = serde_json::to_vec(embedded)?;
        if has_status {
            AnyEntrySet::from_bytes(&embedded_bytes, "application/vc+ld+json", &verifier).await?;
        } else {
            let credential =
                ssi_data_integrity::from_json_slice::<JsonCredential, AnySuite>(&embedded_bytes)?;
            ensure!(credential.verify(&verifier).await?.is_ok(), "invalid issuer proof");
        }
        let issuer_calls = resolver.finish_stage(issuer);
        observations.push(json!({
            "fixture": challenge,
            "holder_proof_resolver_calls": holder_calls,
            "embedded_issuer_proof_resolver_calls": issuer_calls,
        }));
    }
    println!(
        "{}",
        json!({"result": "pass", "resolver": "did:jwk", "observations": observations})
    );
    Ok(())
}
