//! Native SSI proof and DID transport conformance with synthetic fixtures.

use std::{
    fs, net::Ipv4Addr, path::PathBuf, process::Command, sync::mpsc, time::Duration,
};

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::{AnySuite, CryptographicSuite, ProofOptions};
use ssi_dids::{resolution, DIDResolver, VerificationMethodDIDResolver, DID, DIDJWK, DIDWeb};
use ssi_jwk::JWK;
use ssi_status::{
    any::{AnyEntrySet, AnyStatusMap},
    bitstring_status_list::BitstringStatusListEntrySetCredential,
    EncodedStatusMap, FromBytes, StatusMap, StatusMapEntry, StatusMapEntrySet, StatusPurpose,
};
use ssi_vc::v2::syntax::{JsonCredential, JsonPresentation};
use ssi_verification_methods::{ProofPurpose, ReferenceOrOwned, SingleSecretSigner};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

const ISSUER_PATH: &str = "/issuer/did.json";
const STATUS_URL: &str = "https://fixture.invalid/status";
const DOMAIN: &str = "https://fixture.invalid/verifier";
const CREATED: &str = "2026-01-02T00:00:00Z";
const VC_MEDIA: &str = "application/vc+ld+json";
const DID_MEDIA: &str = "application/did+ld+json";
const DEADLINE: Duration = Duration::from_secs(5);

struct FixtureResolver<'a> {
    issuer: &'a str,
    signing_document: Option<&'a [u8]>,
}

impl DIDResolver for FixtureResolver<'_> {
    async fn resolve_representation<'a>(
        &'a self,
        did: &'a DID,
        options: resolution::Options,
    ) -> Result<resolution::Output<Vec<u8>>, resolution::Error> {
        if did.as_str() == self.issuer {
            match self.signing_document {
                Some(document) => Ok(resolution::Output::from_content(
                    document.to_vec(),
                    Some(DID_MEDIA.into()),
                )),
                None => DIDWeb.resolve_representation(did, options).await,
            }
        } else if did.as_str().starts_with("did:jwk:") {
            DIDJWK.resolve_representation(did, options).await
        } else {
            Err(resolution::Error::NotFound)
        }
    }
}

async fn issuer_document(issuer: &str, key: &JWK) -> Result<Vec<u8>> {
    let local_did = DIDJWK::generate(key);
    let mut options = resolution::Options::default();
    options.parameters.public_key_format = Some("JsonWebKey2020".into());
    let local = DIDJWK.resolve_representation(&local_did, options).await?;
    let mut document: Value = serde_json::from_slice(&local.document)?;
    document["id"] = json!(issuer);
    document["verificationMethod"][0]["id"] = json!(format!("{issuer}#0"));
    document["verificationMethod"][0]["controller"] = json!(issuer);
    Ok(serde_json::to_vec(&document)?)
}

async fn serve_document(
    listener: TcpListener,
    document: Vec<u8>,
    requests: mpsc::Sender<()>,
) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        timeout(DEADLINE, stream.read_line(&mut line)).await??;
        ensure!(
            line.trim_end() == format!("GET {ISSUER_PATH} HTTP/1.1"),
            "unexpected fixture request"
        );
        loop {
            line.clear();
            ensure!(
                timeout(DEADLINE, stream.read_line(&mut line)).await?? > 0,
                "incomplete headers"
            );
            if line == "\r\n" {
                break;
            }
        }
        requests.send(())?;
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {DID_MEDIA}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            document.len()
        );
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(&document).await?;
        stream.shutdown().await?;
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
async fn verifies_synthetic_web_issuer_in_both_presentation_arms() -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let issuer = format!("did:web:127.0.0.1%3A{}:issuer", listener.local_addr()?.port());
    let key: JWK = serde_json::from_str(include_str!("../fixtures/test-secret-key.jwk"))?;
    let document = issuer_document(&issuer, &key).await?;
    let signer = SingleSecretSigner::new(key.clone()).into_local();
    let signing_resolver = VerificationMethodDIDResolver::new(FixtureResolver {
        issuer: &issuer,
        signing_document: Some(&document),
    });

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&dir)?;
    let credential_path = dir.join(format!("loopback-web-{}.json", std::process::id()));
    let mut presentations = Vec::new();
    for (challenge, has_status) in [("status", true), ("no-status", false)] {
        let mut credential = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": issuer,
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"id": "did:example:synthetic-subject"},
        });
        if has_status {
            credential["credentialStatus"] = json!({
                "id": format!("{STATUS_URL}#0"), "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation", "statusListIndex": "0",
                "statusListCredential": STATUS_URL, "statusSize": 1,
            });
        }
        let method = ReferenceOrOwned::Reference(format!("{issuer}#0").parse()?);
        let mut options = ProofOptions::from_method(method);
        options.created = Some(CREATED.parse()?);
        let suite = AnySuite::JsonWebSignature2020;
        let signed = if has_status {
            let credential: BitstringStatusListEntrySetCredential =
                serde_json::from_value(credential)?;
            let secured = suite.sign(credential, &signing_resolver, &signer, options).await?;
            serde_json::to_vec(&secured)?
        } else {
            let credential: JsonCredential = serde_json::from_value(credential)?;
            let secured = suite.sign(credential, &signing_resolver, &signer, options).await?;
            serde_json::to_vec(&secured)?
        };
        fs::write(&credential_path, signed)?;
        let bytes = generate(
            env!("CARGO_BIN_EXE_spruceid-presentation-fixture-generator"),
            &[
                "--credential",
                credential_path.to_str().context("fixture path is not UTF-8")?,
                "--challenge",
                challenge,
                "--domain",
                DOMAIN,
                "--created",
                CREATED,
            ],
        );
        fs::remove_file(&credential_path)?;
        presentations.push((challenge, has_status, bytes?));
    }

    let verifier =
        VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(FixtureResolver {
            issuer: &issuer,
            signing_document: None,
        }));
    let list = generate(
        env!("CARGO_BIN_EXE_spruceid-status-list-generator"),
        &["--status-list-url", STATUS_URL, "--created", CREATED],
    )?;
    let list = AnyStatusMap::from_bytes(&list, VC_MEDIA, &verifier)
        .await
        .context("verify the signed local status list")?
        .decode()?;

    let (sent, received) = mpsc::channel();
    let server = tokio::spawn(serve_document(listener, document, sent));
    let mut observations = Vec::new();
    for (challenge, has_status, bytes) in presentations {
        let presentation =
            ssi_data_integrity::from_json_slice::<JsonPresentation<Value>, AnySuite>(&bytes)?;
        ensure!(
            timeout(DEADLINE, presentation.verify(&verifier)).await??.is_ok(),
            "invalid holder proof"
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
        let holder_stage_gets = received.try_iter().count();
        assert_eq!(holder_stage_gets, 0, "issuer requests during holder proof");

        let [credential] = presentation.claims.verifiable_credentials.as_slice() else {
            anyhow::bail!("expected one embedded credential");
        };
        assert_eq!(credential["issuer"], issuer);
        assert_eq!(credential.get("credentialStatus").is_some(), has_status);
        let bytes = serde_json::to_vec(credential)?;
        let status = if has_status {
            let entries = timeout(DEADLINE, AnyEntrySet::from_bytes(&bytes, VC_MEDIA, &verifier))
                .await?
                .context("verify the embedded Bitstring credential")?;
            let entry = entries
                .get_entry(StatusPurpose::Revocation)
                .context("missing status entry")?;
            assert_eq!(entry.status_list_url().as_str(), STATUS_URL);
            assert_eq!(list.get_entry(&entry)?, Some(0));
            "active"
        } else {
            let credential =
                ssi_data_integrity::from_json_slice::<JsonCredential, AnySuite>(&bytes)?;
            ensure!(
                timeout(DEADLINE, credential.verify(&verifier)).await??.is_ok(),
                "invalid issuer proof"
            );
            "absent"
        };
        let issuer_gets = received.try_iter().count();
        assert!(issuer_gets > 0, "issuer proof verified without visiting the fixture");
        observations.push(json!({
            "fixture": challenge,
            "issuer_document_gets_during_holder_proof": holder_stage_gets,
            "issuer_document_gets_during_credential_proof": issuer_gets,
            "status": status,
        }));
    }
    assert!(!server.is_finished(), "fixture server ended during verification");
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    println!(
        "{}",
        json!({
            "result": "pass",
            "transport": "loopback HTTP",
            "issuer_document_path": ISSUER_PATH,
            "holder_method": "did:jwk",
            "issuer_method": "did:web",
            "observations": observations,
        })
    );
    Ok(())
}
