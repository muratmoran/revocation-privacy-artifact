//! Generate a deterministic signed presentation for the promotion controls.

use std::{fs, path::PathBuf, process::ExitCode};

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use serde_json::{json, Value};
use ssi_data_integrity::{AnySuite, CryptographicSuite, ProofOptions};
use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
use ssi_jwk::JWK;
use ssi_vc::v2::syntax::JsonPresentation;
use ssi_verification_methods::{ProofPurpose, ReferenceOrOwned, SingleSecretSigner};

const HOLDER_KEY: &str = include_str!("../../fixtures/holder-secret-key.jwk");

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FixtureProofPurpose {
    Authentication,
    AssertionMethod,
}

impl From<FixtureProofPurpose> for ProofPurpose {
    fn from(value: FixtureProofPurpose) -> Self {
        match value {
            FixtureProofPurpose::Authentication => ProofPurpose::Authentication,
            FixtureProofPurpose::AssertionMethod => ProofPurpose::Assertion,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "spruceid-presentation-fixture-generator",
    about = "Sign a VCDM 2.0 presentation containing an existing secured credential"
)]
struct Args {
    /// Exact secured credential embedded in the presentation.
    #[arg(long)]
    credential: PathBuf,

    /// Verifier-generated challenge placed in the signed proof.
    #[arg(long)]
    challenge: String,

    /// Verifier security domain placed in the signed proof.
    #[arg(long)]
    domain: String,

    /// Explicit proof creation time. Tests freeze this value; research runs
    /// supply the current time and retain it in the run record.
    #[arg(long)]
    created: String,

    /// Used only by the negative proof-purpose control.
    #[arg(long, value_enum, default_value_t = FixtureProofPurpose::Authentication)]
    proof_purpose: FixtureProofPurpose,

    /// Corrupt the embedded credential proof before signing the outer VP.
    /// This creates a valid VP proof containing an invalid VC proof.
    #[arg(long)]
    tamper_embedded_credential: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match generate(Args::parse()).await {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn generate(args: Args) -> Result<String> {
    let mut credential: Value = serde_json::from_slice(
        &fs::read(&args.credential)
            .with_context(|| format!("read credential {}", args.credential.display()))?,
    )
    .context("parse embedded credential")?;
    if args.tamper_embedded_credential {
        tamper_proof(&mut credential).context("tamper embedded credential proof")?;
    }

    let key: JWK = serde_json::from_str(HOLDER_KEY).context("parse holder fixture JWK")?;
    let did_url = DIDJWK::generate_url(&key.to_public());
    let holder = did_url
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .unwrap_or(did_url.as_str())
        .to_owned();

    // A typed SpruceID VCDM 2.0 presentation preserves the exact embedded
    // secured credential as JSON. Embedded proof verification remains a
    // separate native AnyEntrySet step in the verifier.
    let presentation: JsonPresentation<Value> = serde_json::from_value(json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "holder": holder,
        "verifiableCredential": [credential]
    }))
    .context("construct typed SpruceID presentation")?;

    let resolver = VerificationMethodDIDResolver::new(DIDJWK);
    let signer = SingleSecretSigner::new(key.clone()).into_local();
    let verification_method = ReferenceOrOwned::Reference(did_url.into());
    let suite = AnySuite::pick(&key, Some(&verification_method))
        .context("no SpruceID cryptographic suite for holder fixture key")?;
    let mut options = ProofOptions::from_method(verification_method);
    options.created = Some(args.created.parse().context("parse --created")?);
    options.proof_purpose = args.proof_purpose.into();
    options.challenge = Some(args.challenge);
    options.domains = vec![args.domain];

    let secured = suite
        .sign(presentation, &resolver, &signer, options)
        .await
        .context("sign presentation fixture")?;
    serde_json::to_string_pretty(&secured).context("serialize presentation fixture")
}

fn tamper_proof(credential: &mut Value) -> Result<()> {
    let proof = credential
        .get_mut("proof")
        .and_then(Value::as_object_mut)
        .context("credential proof must be an object")?;
    for field in ["jws", "proofValue"] {
        if let Some(value) = proof
            .get_mut(field)
            .and_then(|value| value.as_str())
            .map(str::to_owned)
        {
            let mut bytes = value.into_bytes();
            let position = match field {
                "jws" => bytes
                    .iter()
                    .rposition(|byte| *byte == b'.')
                    .map(|index| index + 1)
                    .filter(|index| *index < bytes.len()),
                _ => (bytes.len() > 1).then_some(1),
            }
            .context("credential signature is empty")?;
            bytes[position] = if bytes[position] == b'A' { b'B' } else { b'A' };
            *proof.get_mut(field).expect("field exists") =
                Value::String(String::from_utf8(bytes).expect("signature is ASCII"));
            return Ok(());
        }
    }
    bail!("credential proof has neither jws nor proofValue")
}
