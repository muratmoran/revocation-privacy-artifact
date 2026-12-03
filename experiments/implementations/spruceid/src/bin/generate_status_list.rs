//! Generate and sign a minimum-sized W3C Bitstring Status List credential.

use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::Parser;
use iref::UriBuf;
use serde_json::json;
use ssi_data_integrity::{AnySuite, CryptographicSuite, ProofOptions};
use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
use ssi_jwk::JWK;
use ssi_status::bitstring_status_list::{
    BitstringStatusListCredential, SizedStatusList, StatusPurpose, StatusSize, TimeToLive,
};
use ssi_verification_methods::{ReferenceOrOwned, SingleSecretSigner};

const KEY: &str = include_str!("../../fixtures/test-secret-key.jwk");
const MINIMUM_ENTRIES: usize = 131_072;

#[derive(Debug, Parser)]
#[command(
    name = "spruceid-status-list-generator",
    about = "Generate a signed one-bit W3C Bitstring Status List credential"
)]
struct Args {
    #[arg(long)]
    status_list_url: String,

    /// Index to set to one. May be repeated.
    #[arg(long)]
    revoked_index: Vec<usize>,

    #[arg(long, default_value_t = MINIMUM_ENTRIES)]
    entry_count: usize,

    #[arg(long, default_value = "2026-01-01T00:00:00Z")]
    valid_from: String,

    #[arg(long, default_value = "2035-01-01T00:00:00Z")]
    valid_until: String,

    #[arg(long)]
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
    if args.entry_count < MINIMUM_ENTRIES {
        bail!(
            "entry count {} is below the frozen minimum {MINIMUM_ENTRIES}",
            args.entry_count
        )
    }
    let status_url: UriBuf = args
        .status_list_url
        .parse()
        .context("--status-list-url must be an absolute URI")?;
    for index in &args.revoked_index {
        if *index >= args.entry_count {
            bail!("revoked index {index} is outside the configured list")
        }
    }

    let status_size = StatusSize::try_from(1u8).context("construct one-bit status size")?;
    let mut list = SizedStatusList::new(status_size, TimeToLive::default());
    for _ in 0..args.entry_count {
        list.push(0).context("append status value")?;
    }
    for index in args.revoked_index {
        list.set(index, 1).context("set revoked status value")?;
    }

    let key: JWK = serde_json::from_str(KEY).context("parse fixture JWK")?;
    let did_url = DIDJWK::generate_url(&key.to_public());
    let issuer = did_url
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .unwrap_or(did_url.as_str());
    let subject_id = format!("{}#list", status_url.as_str());
    let credential = BitstringStatusListCredential::new(
        Some(status_url),
        list.to_credential_subject(
            Some(
                subject_id
                    .parse()
                    .context("construct status-list subject URI")?,
            ),
            StatusPurpose::Revocation,
        ),
    );
    let mut value = serde_json::to_value(credential).context("serialize status credential")?;
    let object = value
        .as_object_mut()
        .context("status credential must serialize as an object")?;
    object.insert("issuer".to_owned(), json!(issuer));
    object.insert("validFrom".to_owned(), json!(args.valid_from));
    object.insert("validUntil".to_owned(), json!(args.valid_until));
    let credential: BitstringStatusListCredential =
        serde_json::from_value(value).context("construct typed status-list credential")?;

    let resolver = VerificationMethodDIDResolver::new(DIDJWK);
    let signer = SingleSecretSigner::new(key.clone()).into_local();
    let verification_method = ReferenceOrOwned::Reference(did_url.into());
    let suite = AnySuite::pick(&key, Some(&verification_method))
        .context("no SpruceID cryptographic suite for fixture key")?;
    let mut options = ProofOptions::from_method(verification_method);
    options.created = Some(args.created.parse().context("parse --created timestamp")?);
    let secured = suite
        .sign(credential, &resolver, &signer, options)
        .await
        .context("sign status-list credential")?;
    serde_json::to_string_pretty(&secured).context("serialize secured status-list credential")
}
