#![recursion_limit = "256"]

use std::{
    fs,
    num::NonZeroUsize,
    path::PathBuf,
    process::ExitCode,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use iref::{Uri, UriBuf};
use serde_json::json;
use ssi_claims_core::VerificationParameters;
use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
use ssi_status::{
    any::{AnyEntrySet, AnyStatusMap, AnyStatusMapEntryRef},
    client::{Cached, HttpClient, MaybeCached, ProviderError, TypedStatusMapProvider},
    EncodedStatusMap, FromBytes, StatusMap, StatusMapEntry, StatusMapEntrySet, StatusPurpose,
};

const ADAPTER_SCHEMA: &str = "vc-unlinkability.spruceid-verification/v1";
const SSI_REVISION: &str = "89630368438c81b55335362b21621d3aadd48d93";

/// Size-preserving key adapter for SpruceID's native providers.
///
/// `iref::Uri` is an unsized type, while the pinned `Cached<I, ...>` declares
/// a sized `I`. This shim gives the cache an owned `UriBuf` key and delegates
/// every retrieval unchanged to the native `HttpClient`.
struct OwnedUriHttpClient<V>(HttpClient<V>);

impl<T, V> TypedStatusMapProvider<UriBuf, T> for OwnedUriHttpClient<V>
where
    T: EncodedStatusMap,
    HttpClient<V>: TypedStatusMapProvider<Uri, T>,
{
    async fn get_typed(&self, url: &UriBuf) -> Result<MaybeCached<T::Decoded>, ProviderError> {
        let borrowed = Uri::new(url.as_bytes())
            .map_err(|_| ProviderError::Internal("cached URI key became invalid".to_owned()))?;
        self.0.get_typed(borrowed).await
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    /// Use SpruceID's HttpClient directly; every repetition dereferences the list.
    Uncached,
    /// Wrap SpruceID's HttpClient in SpruceID's TTL-aware Cached provider.
    Cached,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Uncached => "uncached",
            Self::Cached => "cached",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "spruceid-admission-adapter",
    version,
    about = "Exercise SpruceID SSI's native Bitstring Status List retrieval path"
)]
struct Args {
    /// Signed credential containing a BitstringStatusListEntry.
    #[arg(long)]
    credential: PathBuf,

    /// Credential media type passed unchanged to SpruceID SSI.
    #[arg(long, default_value = "application/vc+ld+json")]
    media_type: String,

    /// Native provider composition to exercise.
    #[arg(long, value_enum, default_value_t = Mode::Uncached)]
    mode: Mode,

    /// Number of checks made in this process. Needed to observe a warm cache.
    #[arg(long, default_value = "1")]
    repeat: NonZeroUsize,

    /// Delay between checks in milliseconds.
    #[arg(long, default_value_t = 0)]
    interval_ms: u64,

    /// Cap the native cache lifetime in milliseconds. The embedded list TTL
    /// still applies when it is shorter. Omit to use only the embedded TTL.
    #[arg(long)]
    max_ttl_ms: Option<u64>,

    /// Opaque experiment label copied to every JSONL record.
    #[arg(long, default_value = "")]
    label: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{}",
                json!({
                    "schema": ADAPTER_SCHEMA,
                    "implementation": "spruceid-ssi",
                    "ssi_revision": SSI_REVISION,
                    "error": format!("{error:#}"),
                })
            );
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<()> {
    let bytes = fs::read(&args.credential)
        .with_context(|| format!("read credential {}", args.credential.display()))?;

    // This is the verifier configuration used by SpruceID's upstream
    // status_list_client example. FromBytesOptions::default() is retained:
    // neither the presented credential nor downloaded list may be unsecured.
    let verifier =
        VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
    let entry_set = AnyEntrySet::from_bytes(&bytes, &args.media_type, &verifier)
        .await
        .context("SpruceID rejected the credential or its proof")?;
    let entry = entry_set
        .get_entry(StatusPurpose::Revocation)
        .context("credential has no revocation status entry")?;

    match args.mode {
        Mode::Uncached => {
            let provider = HttpClient::new(verifier);
            run_checks(&provider, entry.status_list_url(), &entry, &args).await
        }
        Mode::Cached => {
            let maximum_ttl = args.max_ttl_ms.map(Duration::from_millis);
            let status_url = entry.status_list_url().to_owned();
            let provider = Cached::<UriBuf, AnyStatusMap, _>::new(
                OwnedUriHttpClient(HttpClient::new(verifier)),
                maximum_ttl,
            );
            run_checks(&provider, &status_url, &entry, &args).await
        }
    }
}

async fn run_checks<I, P>(
    provider: &P,
    status_url: &I,
    entry: &AnyStatusMapEntryRef<'_>,
    args: &Args,
) -> Result<()>
where
    I: ?Sized,
    P: TypedStatusMapProvider<I, AnyStatusMap>,
{
    for iteration in 1..=args.repeat.get() {
        if iteration > 1 && args.interval_ms > 0 {
            tokio::time::sleep(Duration::from_millis(args.interval_ms)).await;
        }

        let started = Instant::now();
        // This call is intentionally the only dereference path. It invokes
        // SpruceID SSI's provider; the adapter never performs an HTTP fetch.
        let status_map = provider
            .get_typed(status_url)
            .await
            .context("SpruceID status provider failed")?;
        let elapsed_ns = started.elapsed().as_nanos();
        let provider_result = match &status_map {
            MaybeCached::Cached(_) => "cached-provider",
            MaybeCached::NotCached(_) => "http-provider",
        };
        let status = status_map
            .get_entry(entry)
            .context("invalid status size or index")?;
        let Some(status) = status else {
            bail!(
                "status index {} is outside the downloaded list",
                entry.key()
            );
        };

        println!(
            "{}",
            json!({
                "schema": ADAPTER_SCHEMA,
                "implementation": "spruceid-ssi",
                "ssi_revision": SSI_REVISION,
                "label": args.label,
                "mode": args.mode.as_str(),
                "iteration": iteration,
                "status_list_url": entry.status_list_url().as_str(),
                "status_index": entry.key(),
                "raw_status": status,
                "decision": if status == 0 { "valid" } else { "revoked" },
                "provider_result": provider_result,
                "elapsed_ns": elapsed_ns,
                "max_ttl_ms": args.max_ttl_ms,
            })
        );
    }

    Ok(())
}
