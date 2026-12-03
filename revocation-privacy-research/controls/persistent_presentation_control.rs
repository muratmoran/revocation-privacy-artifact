//! Offline control for retaining one SSI verifier and status cache across presentations.

use std::{cell::Cell, fs, path::PathBuf, process::Command};

use anyhow::{ensure, Context, Result};
use iref::UriBuf;
use serde_json::{json, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::AnySuite;
use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
use ssi_status::{
    any::{AnyEntrySet, AnyStatusMap},
    client::{Cached, MaybeCached, ProviderError, TypedStatusMapProvider},
    EncodedStatusMap, FromBytes, StatusMap, StatusMapEntry, StatusMapEntrySet, StatusPurpose,
};
use ssi_vc::v2::syntax::{JsonCredential, JsonPresentation};
use ssi_verification_methods::{AnyMethod, ProofPurpose};

const STATUS_URL: &str = "https://fixture.invalid/status";
const DOMAIN: &str = "https://fixture.invalid/verifier";
const CREATED: &str = "2026-01-02T00:00:00Z";
const MEDIA_TYPE: &str = "application/vc+ld+json";

type FixtureVerifier = VerificationParameters<VerificationMethodDIDResolver<DIDJWK, AnyMethod>>;

struct FixtureStatusSource<'a> {
    verifier: &'a FixtureVerifier,
    reads: &'a Cell<u32>,
    bytes: Vec<u8>,
}

impl TypedStatusMapProvider<UriBuf, AnyStatusMap> for FixtureStatusSource<'_> {
    async fn get_typed(
        &self,
        url: &UriBuf,
    ) -> Result<MaybeCached<<AnyStatusMap as EncodedStatusMap>::Decoded>, ProviderError> {
        assert_eq!(url.as_str(), STATUS_URL);
        self.reads.set(self.reads.get() + 1);
        let signed = AnyStatusMap::from_bytes(&self.bytes, MEDIA_TYPE, self.verifier)
            .await
            .map_err(|error| ProviderError::Encoded(error.to_string()))?;
        signed
            .decode()
            .map(MaybeCached::NotCached)
            .map_err(|error| ProviderError::Decoding(error.to_string()))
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
async fn separate_presentations_reuse_verified_status_in_one_process() -> Result<()> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(std::process::id().to_string());
    fs::create_dir_all(&dir)?;
    let presentation_inputs = [
        ("cold", 0, false, Some(0)),
        ("no-status", 1, true, None),
        ("warm", 0, false, Some(0)),
        ("revoked", 2, false, Some(1)),
    ];
    let mut presentations = Vec::new();
    for (challenge, index, omit_status, expected_status) in presentation_inputs {
        let index = index.to_string();
        let mut args = vec![index.as_str(), "--status-list-url", STATUS_URL];
        if omit_status {
            args.push("--omit-status");
        }
        let path = dir.join(format!("persistent-{challenge}.json"));
        fs::write(
            &path,
            generate(env!("CARGO_BIN_EXE_spruceid-fixture-generator"), &args)?,
        )?;
        let bytes = generate(
            env!("CARGO_BIN_EXE_spruceid-presentation-fixture-generator"),
            &[
                "--credential",
                path.to_str().context("fixture path is not UTF-8")?,
                "--challenge",
                challenge,
                "--domain",
                DOMAIN,
                "--created",
                CREATED,
            ],
        )?;
        presentations.push((challenge, expected_status, bytes));
    }

    let verifier =
        VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
    let reads = Cell::new(0);
    let cache = Cached::new(
        FixtureStatusSource {
            verifier: &verifier,
            reads: &reads,
            bytes: generate(
                env!("CARGO_BIN_EXE_spruceid-status-list-generator"),
                &[
                    "--status-list-url",
                    STATUS_URL,
                    "--created",
                    CREATED,
                    "--revoked-index",
                    "2",
                ],
            )?,
        },
        None,
    );
    let mut observations = Vec::new();
    for (challenge, expected_status, bytes) in presentations {
        let presentation =
            ssi_data_integrity::from_json_slice::<JsonPresentation<Value>, AnySuite>(&bytes)?;
        ensure!(
            presentation.verify(&verifier).await?.is_ok(),
            "invalid presentation proof"
        );
        let [proof] = presentation.proofs.as_slice() else {
            anyhow::bail!("expected one presentation proof");
        };
        assert_eq!(proof.proof_purpose, ProofPurpose::Authentication);
        assert_eq!(proof.challenge.as_deref(), Some(challenge));
        assert_eq!(proof.domains.as_slice(), [DOMAIN]);
        assert_eq!(
            proof.created.as_ref().context("missing proof creation time")?.to_string(),
            CREATED
        );

        let [credential] = presentation.claims.verifiable_credentials.as_slice() else {
            anyhow::bail!("expected one embedded credential");
        };
        let bytes = serde_json::to_vec(credential)?;
        let status = if credential.get("credentialStatus").is_some() {
            let entries = AnyEntrySet::from_bytes(&bytes, MEDIA_TYPE, &verifier).await?;
            let entry = entries
                .get_entry(StatusPurpose::Revocation)
                .context("missing status entry")?;
            assert_eq!(entry.status_list_url().as_str(), STATUS_URL);
            let map = cache.get_typed(&entry.status_list_url().to_owned()).await?;
            Some(map.get_entry(&entry)?.context("missing status at index")?)
        } else {
            let credential = ssi_data_integrity::from_json_slice::<JsonCredential, AnySuite>(&bytes)?;
            ensure!(
                credential.verify(&verifier).await?.is_ok(),
                "invalid embedded proof"
            );
            None
        };
        assert_eq!(status, expected_status);
        assert_eq!(reads.get(), 1, "source read count after {challenge}");
        observations.push(json!({
            "fixture": challenge,
            "status": status,
            "cumulative_source_reads": reads.get(),
        }));
    }
    println!(
        "{}",
        json!({"result": "pass", "resolver": "did:jwk", "observations": observations})
    );
    Ok(())
}
