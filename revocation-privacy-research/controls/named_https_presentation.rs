//! Native SSI proof conformance with a test-scoped, hostname-validating TLS client.

use super::*;
use std::net::SocketAddr;

const ISSUER_HOST: &str = "issuer.fixture.invalid";
const STATUS_HOST: &str = "status.fixture.invalid";
const WRONG_HOST: &str = "wrong.fixture.invalid";

struct HttpsResolver<'a> {
    client: &'a reqwest::Client,
    issuer: &'a str,
    did_url: &'a str,
    prefetched: Option<Vec<u8>>,
    proof_gets: Cell<u32>,
}

impl DIDResolver for HttpsResolver<'_> {
    async fn resolve_representation<'a>(
        &'a self,
        did: &'a DID,
        options: resolution::Options,
    ) -> Result<DidOutput, resolution::Error> {
        if did.as_str().starts_with("did:jwk:") {
            return DIDJWK.resolve_representation(did, options).await;
        }
        if did.as_str() != self.issuer {
            return Err(resolution::Error::NotFound);
        }
        let bytes = match &self.prefetched {
            Some(bytes) => bytes.clone(),
            None => {
                let bytes = fetch(self.client, self.did_url, DID_MEDIA)
                    .await
                    .map_err(|error| resolution::Error::Internal(error.to_string()))?;
                self.proof_gets.set(self.proof_gets.get() + 1);
                bytes
            }
        };
        Ok(DidOutput::from_content(bytes, Some(DID_MEDIA.into())))
    }
}

fn client(root: &[u8], issuer_port: u16, status_port: u16) -> Result<reqwest::Client> {
    let issuer = SocketAddr::from((Ipv4Addr::LOCALHOST, issuer_port));
    let status = SocketAddr::from((Ipv4Addr::LOCALHOST, status_port));
    Ok(reqwest::Client::builder()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(root)?)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .https_only(true)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .resolve(ISSUER_HOST, issuer)
        .resolve(STATUS_HOST, status)
        .resolve(WRONG_HOST, issuer)
        .build()?)
}

async fn fetch(client: &reqwest::Client, url: &str, media: &str) -> Result<Vec<u8>> {
    let response = client.get(url).send().await?.error_for_status()?;
    assert_eq!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .context("missing content type")?,
        media
    );
    Ok(response.bytes().await?.to_vec())
}

async fn presentation(
    key: &IssuerKey,
    issuer: &str,
    status_url: Option<&str>,
    challenge: &str,
    directory: &std::path::Path,
) -> Result<Vec<u8>> {
    let signer = SingleSecretSigner::new(key.key.clone()).into_local();
    let sign_with = VerificationMethodDIDResolver::new(Resolver {
        signing_copy: Some(&key.document),
        ..Resolver::new(issuer, Policy::Direct)
    });
    let mut options = ProofOptions::from_method(ReferenceOrOwned::Reference(key.method.parse()?));
    options.created = Some(CREATED.parse()?);
    let suite = AnySuite::JsonWebSignature2020;
    let mut claims = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
        "issuer": issuer, "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {"id": "did:example:synthetic-subject"},
    });
    let signed = if let Some(url) = status_url {
        claims["credentialStatus"] = json!({
            "id": format!("{url}#0"), "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
            "statusListIndex": "0", "statusListCredential": url, "statusSize": 1,
        });
        let typed: BitstringStatusListEntrySetCredential = serde_json::from_value(claims)?;
        serde_json::to_vec(&suite.sign(typed, &sign_with, &signer, options).await?)?
    } else {
        let typed: JsonCredential = serde_json::from_value(claims)?;
        serde_json::to_vec(&suite.sign(typed, &sign_with, &signer, options).await?)?
    };
    let path = directory.join("credential.json");
    fs::write(&path, signed)?;
    invoke(
        env!("CARGO_BIN_EXE_spruceid-presentation-fixture-generator"),
        &[
            "--credential",
            path.to_str().context("fixture path")?,
            "--challenge",
            challenge,
            "--domain",
            DOMAIN,
            "--created",
            CREATED,
        ],
    )
}

#[tokio::test]
async fn named_https_fixture_control() -> Result<()> {
    let directory =
        PathBuf::from(std::env::var_os("D5_TLS_FIXTURE_DIRECTORY").context("fixture directory")?);
    let config: Value = serde_json::from_slice(&fs::read(directory.join("fixture.json"))?)?;
    let issuer_port = u16::try_from(config["issuer_port"].as_u64().context("issuer port")?)?;
    let status_port = u16::try_from(config["status_port"].as_u64().context("status port")?)?;
    let issuer = format!("did:web:{ISSUER_HOST}%3A{issuer_port}:issuer");
    let did_url = format!("https://{ISSUER_HOST}:{issuer_port}/issuer/did.json");
    let key = IssuerKey::new(&issuer, "issuer-key")?;
    fs::write(directory.join("did.json"), &key.document)?;

    let trusted = client(
        &fs::read(directory.join("trusted.pem"))?,
        issuer_port,
        status_port,
    )?;
    let unrelated_root = client(
        &fs::read(directory.join("untrusted.pem"))?,
        issuer_port,
        status_port,
    )?;
    assert!(unrelated_root
        .get(&did_url)
        .send()
        .await
        .unwrap_err()
        .is_connect());
    let wrong_name = format!("https://{WRONG_HOST}:{issuer_port}/issuer/did.json");
    assert!(trusted
        .get(wrong_name)
        .send()
        .await
        .unwrap_err()
        .is_connect());

    let holder = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
        Resolver::new(&issuer, Policy::Direct),
    ));
    let list_verifier =
        VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
    let mut outcomes = Vec::new();
    for (topology, list_host, list_port) in [
        ("shared", ISSUER_HOST, issuer_port),
        ("separate", STATUS_HOST, status_port),
    ] {
        let status_url = format!("https://{list_host}:{list_port}/status/1");
        let list_fixture = invoke(
            env!("CARGO_BIN_EXE_spruceid-status-list-generator"),
            &["--status-list-url", &status_url, "--created", CREATED],
        )?;
        fs::write(
            directory.join(format!("{topology}-status.json")),
            list_fixture,
        )?;
        let bytes = fetch(&trusted, &status_url, VC_MEDIA).await?;
        let list = AnyStatusMap::from_bytes(&bytes, VC_MEDIA, &list_verifier)
            .await?
            .decode()?;

        for mode in ["on-demand", "prefetched"] {
            let prefetched = if mode == "prefetched" {
                Some(fetch(&trusted, &did_url, DID_MEDIA).await?)
            } else {
                None
            };
            let verifier = VerificationParameters::from_resolver(
                VerificationMethodDIDResolver::new(HttpsResolver {
                    client: &trusted,
                    issuer: &issuer,
                    did_url: &did_url,
                    prefetched,
                    proof_gets: Cell::new(0),
                }),
            );
            let proof_gets = &verifier.resolver.resolver().proof_gets;
            for with_status in [true, false] {
                let before = proof_gets.get();
                let challenge = format!("{topology}-{mode}-{with_status}");
                let bytes = presentation(
                    &key,
                    &issuer,
                    with_status.then_some(status_url.as_str()),
                    &challenge,
                    &directory,
                )
                .await?;
                let embedded = embedded_credential(&bytes, &challenge, &holder).await?;
                if with_status {
                    let entries = AnyEntrySet::from_bytes(&embedded, VC_MEDIA, &verifier).await?;
                    let entry = entries
                        .get_entry(StatusPurpose::Revocation)
                        .context("missing status entry")?;
                    assert_eq!(entry.status_list_url().as_str(), status_url);
                    assert_eq!(list.get_entry(&entry)?, Some(0));
                } else {
                    let credential =
                        ssi_data_integrity::from_json_slice::<JsonCredential, AnySuite>(&embedded)?;
                    ensure!(
                        credential.verify(&verifier).await?.is_ok(),
                        "invalid issuer proof"
                    );
                }
                let gets = proof_gets.get() - before;
                assert_eq!(gets, u32::from(mode == "on-demand"));
                outcomes.push(json!({
                    "topology": topology, "mode": mode, "has_status": with_status,
                    "verified": true, "issuer_document_gets_during_proof": gets,
                }));
            }
        }
    }
    println!(
        "D5_TLS={}",
        json!({"result":"pass", "wrong_root_refused":true,
        "wrong_hostname_refused":true, "outcomes":outcomes, "tls_client":"Reqwest 0.13.4 / Rustls 0.23.41 with fixture-only root"})
    );
    Ok(())
}
