//! Sign a controlled admission credential for deterministic or common-corpus tests.

use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde_json::json;
use ssi_data_integrity::{AnySuite, CryptographicSuite, ProofOptions};
use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
use ssi_jwk::JWK;
use ssi_status::bitstring_status_list::BitstringStatusListEntrySetCredential;
use ssi_vc::v2::syntax::JsonCredential;
use ssi_verification_methods::{ReferenceOrOwned, SingleSecretSigner};

const KEY: &str = include_str!("../../fixtures/test-secret-key.jwk");
const FIXED_PROOF_TIME: &str = "2026-07-11T00:00:00Z";

#[derive(Debug, Parser)]
#[command(
    name = "spruceid-fixture-generator",
    about = "Sign a VCDM 2.0 credential with a Bitstring Status List entry"
)]
struct Args {
    /// Zero-based status-list index.
    index: usize,

    /// Signed status-list URL. Research runs provide the common HTTPS URI.
    #[arg(long, default_value = "http://127.0.0.1:3000/#statusList")]
    status_list_url: String,

    /// Optional full status-entry identifier.
    #[arg(long)]
    status_entry_id: Option<String>,

    /// Optional credential identifier.
    #[arg(long)]
    credential_id: Option<String>,

    /// Optional credential-subject identifier.
    #[arg(long)]
    subject_id: Option<String>,

    /// Additional synthetic credentialSubject claims as a JSON object.
    #[arg(long, default_value = "{}")]
    subject_claims_json: String,

    #[arg(long, default_value = "2026-01-01T00:00:00Z")]
    valid_from: String,

    #[arg(long)]
    valid_until: Option<String>,

    /// Generate a proof-valid credential without credentialStatus. This is a
    /// randomized-pilot presentation control, not a status credential.
    #[arg(long)]
    omit_status: bool,

    /// Data Integrity proof creation time.
    #[arg(long, default_value = FIXED_PROOF_TIME)]
    created: String,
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
    let index = args.index;
    let key: JWK = serde_json::from_str(KEY).context("parse fixture JWK")?;
    let did_url = DIDJWK::generate_url(&key.to_public());
    let issuer = did_url
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .unwrap_or(did_url.as_str());

    let mut subject = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
        &args.subject_claims_json,
    )
    .context("--subject-claims-json must be a JSON object")?;
    if subject.contains_key("id") {
        bail!("--subject-claims-json must not override the subject id")
    }
    subject.insert(
        "id".to_owned(),
        args.subject_id
            .unwrap_or_else(|| format!("did:example:subject-{index}"))
            .into(),
    );

    let mut value = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": args.credential_id.unwrap_or_else(||
            format!("https://example.test/credentials/spruceid-pilot-{index}")),
        "type": ["VerifiableCredential"],
        "issuer": issuer,
        "validFrom": args.valid_from,
        "credentialSubject": subject
    });
    if !args.omit_status {
        value.as_object_mut().expect("credential is an object").insert(
            "credentialStatus".to_owned(),
            json!({
                "id": args.status_entry_id.unwrap_or_else(||
                    format!("https://example.test/status/controlled#{index}")),
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": index.to_string(),
                "statusListCredential": args.status_list_url,
                "statusSize": 1
            }),
        );
    }
    if let Some(valid_until) = args.valid_until {
        value
            .as_object_mut()
            .expect("credential is an object")
            .insert("validUntil".to_owned(), valid_until.into());
    }
    let resolver = VerificationMethodDIDResolver::new(DIDJWK);
    let signer = SingleSecretSigner::new(key.clone()).into_local();
    let verification_method = ReferenceOrOwned::Reference(did_url.into());
    let suite = AnySuite::pick(&key, Some(&verification_method))
        .context("no SpruceID cryptographic suite for fixture key")?;
    let mut options = ProofOptions::from_method(verification_method);
    options.created = Some(args.created.parse().context("parse --created timestamp")?);
    if args.omit_status {
        let credential: JsonCredential =
            serde_json::from_value(value).context("construct no-status VCDM 2.0 credential")?;
        let secured = suite
            .sign(credential, &resolver, &signer, options)
            .await
            .context("sign no-status fixture credential")?;
        serde_json::to_string_pretty(&secured).context("serialize no-status fixture credential")
    } else {
        let credential: BitstringStatusListEntrySetCredential = serde_json::from_value(value)
            .context("construct BitstringStatusListEntrySetCredential")?;
        let secured = suite
            .sign(credential, &resolver, &signer, options)
            .await
            .context("sign fixture credential")?;
        serde_json::to_string_pretty(&secured).context("serialize fixture credential")
    }
}
