//! Tests DID document policies with native SSI and an isolated loopback fixture.

use std::{
    cell::{Cell, RefCell},
    fs,
    net::Ipv4Addr,
    path::PathBuf,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::{AnySuite, CryptographicSuite, ProofOptions};
use ssi_dids::{resolution, DIDResolver, DIDWeb, VerificationMethodDIDResolver, DID, DIDJWK};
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

const INTERVAL: usize = 3;
const MAX_SCHEDULED_AGE: usize = 6;
const DID_MEDIA: &str = "application/did+ld+json";
const VC_MEDIA: &str = "application/vc+ld+json";
const STATUS_URL: &str = "https://fixture.invalid/status";
const DOMAIN: &str = "https://fixture.invalid/verifier";
const CREATED: &str = "2026-01-02T00:00:00Z";

// Some(true) is a status-bearing VP, Some(false) omits status, and None is empty.
const WORKLOAD: [Option<bool>; 12] = [
    Some(true),
    None,
    Some(false),
    None,
    Some(false),
    Some(true),
    None,
    Some(true),
    None,
    Some(false),
    None,
    None,
];

type DidOutput = resolution::Output<Vec<u8>>;
type StatusList = <AnyStatusMap as EncodedStatusMap>::Decoded;
type Verifier<'a> = VerificationParameters<
    VerificationMethodDIDResolver<Resolver<'a>, ssi_verification_methods::AnyMethod>,
>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Direct,
    Cache,
    Scheduled,
}

struct Resolver<'a> {
    issuer: &'a str,
    signing_copy: Option<&'a [u8]>,
    policy: Policy,
    window: Cell<usize>,
    copy: RefCell<Option<(usize, DidOutput)>>,
}

impl<'a> Resolver<'a> {
    fn new(issuer: &'a str, policy: Policy) -> Self {
        Self {
            issuer,
            signing_copy: None,
            policy,
            window: Cell::new(0),
            copy: RefCell::new(None),
        }
    }

    fn fresh_document(&self, age_limit: usize) -> Option<DidOutput> {
        let copy = self.copy.borrow();
        let (loaded, document) = copy.as_ref()?;
        (self.window.get() - loaded < age_limit).then(|| document.clone())
    }

    async fn refresh(&self) -> Result<(), resolution::Error> {
        let did = DID::new(self.issuer).expect("a loopback fixture DID");
        let document = DIDWeb.resolve(did).await?;
        if document.document.document().id.as_str() != self.issuer {
            return Err(resolution::Error::NotFound);
        }
        let copy = DidOutput::new(
            document.document.to_bytes(),
            document.document_metadata,
            document.metadata,
        );
        self.copy.replace(Some((self.window.get(), copy)));
        Ok(())
    }
}

impl DIDResolver for Resolver<'_> {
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
        if let Some(document) = self.signing_copy {
            return Ok(DidOutput::from_content(
                document.to_vec(),
                Some(DID_MEDIA.into()),
            ));
        }
        match self.policy {
            Policy::Direct => DIDWeb.resolve_representation(did, options).await,
            Policy::Cache => {
                if let Some(document) = self.fresh_document(INTERVAL) {
                    return Ok(document);
                }
                self.refresh().await?;
                self.fresh_document(INTERVAL)
                    .ok_or(resolution::Error::NotFound)
            }
            Policy::Scheduled => self
                .fresh_document(MAX_SCHEDULED_AGE)
                .ok_or(resolution::Error::NotFound),
        }
    }
}

#[derive(Default)]
struct FixtureOrigin {
    document: Mutex<Option<Vec<u8>>>,
    requests: AtomicUsize,
}

impl FixtureOrigin {
    fn publish(&self, document: Option<Vec<u8>>) {
        *self.document.lock().unwrap() = document;
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    async fn serve(&self, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            timeout(Duration::from_secs(5), self.respond(BufReader::new(stream))).await??;
        }
    }

    async fn respond(&self, mut stream: BufReader<tokio::net::TcpStream>) -> Result<()> {
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        ensure!(
            line.trim_end() == "GET /issuer/did.json HTTP/1.1",
            "unexpected fixture request"
        );
        loop {
            line.clear();
            ensure!(
                stream.read_line(&mut line).await? > 0,
                "incomplete fixture headers"
            );
            if line == "\r\n" {
                break;
            }
        }
        self.requests.fetch_add(1, Ordering::SeqCst);
        let document = self.document.lock().unwrap().clone();
        let (status, body) = match &document {
            Some(document) => ("200 OK", document.as_slice()),
            None => ("503 Service Unavailable", &[][..]),
        };
        let headers = format!("HTTP/1.1 {status}\r\nContent-Type: {DID_MEDIA}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.shutdown().await?;
        Ok(())
    }
}

struct IssuerKey {
    key: JWK,
    method: String,
    document: Vec<u8>,
}

impl IssuerKey {
    fn new(issuer: &str, fragment: &str) -> Result<Self> {
        let key = JWK::generate_p256();
        let method = format!("{issuer}#{fragment}");
        let document = serde_json::to_vec(&json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
            "id": issuer,
            "verificationMethod": [{"id": method, "type": "JsonWebKey2020", "controller": issuer, "publicKeyJwk": key.to_public()}],
            "assertionMethod": [method],
        }))?;
        Ok(Self {
            key,
            method,
            document,
        })
    }

    async fn presentation(
        &self,
        issuer: &str,
        challenge: &str,
        has_status: bool,
    ) -> Result<Vec<u8>> {
        let resolver = VerificationMethodDIDResolver::new(Resolver {
            signing_copy: Some(&self.document),
            ..Resolver::new(issuer, Policy::Direct)
        });
        let signer = SingleSecretSigner::new(self.key.clone()).into_local();
        let mut options =
            ProofOptions::from_method(ReferenceOrOwned::Reference(self.method.parse()?));
        options.created = Some(CREATED.parse()?);
        let mut claims = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
            "issuer": issuer, "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {"id": "did:example:synthetic-subject"},
        });
        let suite = AnySuite::JsonWebSignature2020;
        let credential = if has_status {
            claims["credentialStatus"] = json!({
                "id": format!("{STATUS_URL}#0"), "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": STATUS_URL,
                "statusSize": 1,
            });
            let claims: BitstringStatusListEntrySetCredential = serde_json::from_value(claims)?;
            serde_json::to_vec(&suite.sign(claims, &resolver, &signer, options).await?)?
        } else {
            let claims: JsonCredential = serde_json::from_value(claims)?;
            serde_json::to_vec(&suite.sign(claims, &resolver, &signer, options).await?)?
        };
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("did-policy-{}.json", std::process::id()));
        fs::create_dir_all(path.parent().context("missing fixture directory")?)?;
        fs::write(&path, credential)?;
        let output = invoke(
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
        );
        fs::remove_file(path)?;
        output
    }
}

fn invoke(binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(binary).args(args).output()?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

async fn embedded_credential(
    bytes: &[u8],
    challenge: &str,
    verifier: &Verifier<'_>,
) -> Result<Vec<u8>> {
    let vp = ssi_data_integrity::from_json_slice::<JsonPresentation<Value>, AnySuite>(bytes)?;
    ensure!(
        vp.verify(verifier).await?.is_ok(),
        "invalid fixture holder proof"
    );
    let [proof] = vp.proofs.as_slice() else {
        anyhow::bail!("expected one VP proof");
    };
    assert_eq!(proof.proof_purpose, ProofPurpose::Authentication);
    assert_eq!(proof.challenge.as_deref(), Some(challenge));
    assert_eq!(proof.domains.as_slice(), [DOMAIN]);
    assert_eq!(
        proof
            .created
            .as_ref()
            .context("missing proof creation time")?
            .to_string(),
        CREATED
    );
    let [credential] = vp.claims.verifiable_credentials.as_slice() else {
        anyhow::bail!("expected one embedded credential");
    };
    Ok(serde_json::to_vec(credential)?)
}

async fn verify_embedded(
    bytes: &[u8],
    status_list: Option<&StatusList>,
    verifier: &Verifier<'_>,
) -> Result<()> {
    if let Some(list) = status_list {
        let entries = AnyEntrySet::from_bytes(bytes, VC_MEDIA, verifier).await?;
        let entry = entries
            .get_entry(StatusPurpose::Revocation)
            .context("missing status entry")?;
        assert_eq!(entry.status_list_url().as_str(), STATUS_URL);
        assert_eq!(list.get_entry(&entry)?, Some(0));
    } else {
        let credential = ssi_data_integrity::from_json_slice::<JsonCredential, AnySuite>(bytes)?;
        ensure!(
            credential.verify(verifier).await?.is_ok(),
            "invalid fixture issuer proof"
        );
    }
    Ok(())
}

#[tokio::test]
async fn compares_refresh_policies_and_checks_key_removal_and_outage() -> Result<()> {
    timeout(Duration::from_secs(20), run_control()).await?
}

async fn run_control() -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let issuer = format!(
        "did:web:127.0.0.1%3A{}:issuer",
        listener.local_addr()?.port()
    );
    let old = IssuerKey::new(&issuer, "old")?;
    let new = IssuerKey::new(&issuer, "new")?;
    let origin = Arc::new(FixtureOrigin::default());
    origin.publish(Some(old.document.clone()));
    let service = origin.clone();
    let server = tokio::spawn(async move { service.serve(listener).await });

    let list = invoke(
        env!("CARGO_BIN_EXE_spruceid-status-list-generator"),
        &["--status-list-url", STATUS_URL, "--created", CREATED],
    )?;
    let local = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
    let list = AnyStatusMap::from_bytes(&list, VC_MEDIA, &local)
        .await?
        .decode()?;
    let mut workload = Vec::new();
    for (window, has_status) in WORKLOAD.into_iter().enumerate() {
        let presentation = match has_status {
            Some(has_status) => {
                let challenge = format!("window-{window}");
                let bytes = old.presentation(&issuer, &challenge, has_status).await?;
                Some((challenge, has_status, bytes))
            }
            None => None,
        };
        workload.push(presentation);
    }

    let mut arms = Vec::new();
    for (label, policy, expected) in [
        ("direct", Policy::Direct, [6, 0, 6]),
        ("cache", Policy::Cache, [3, 0, 3]),
        ("scheduled", Policy::Scheduled, [2, 2, 4]),
    ] {
        let verifier = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
            Resolver::new(&issuer, policy),
        ));
        let resolver = verifier.resolver.resolver();
        let (mut presentation_windows, mut empty_windows, mut total) = (0, 0, 0);
        for (window, presentation) in workload.iter().enumerate() {
            let start = origin.requests();
            resolver.window.set(window);
            if policy == Policy::Scheduled && window % INTERVAL == 0 {
                resolver.refresh().await?;
            }
            let after_refresh = origin.requests();
            if let Some((challenge, has_status, bytes)) = presentation {
                let bytes = embedded_credential(bytes, challenge, &verifier).await?;
                verify_embedded(&bytes, has_status.then_some(&list), &verifier).await?;
            }
            let count = origin.requests() - start;
            if policy == Policy::Scheduled {
                assert_eq!(origin.requests(), after_refresh);
            }
            presentation_windows += usize::from(count > 0 && presentation.is_some());
            empty_windows += usize::from(count > 0 && presentation.is_none());
            total += count;
        }
        assert_eq!(
            [presentation_windows, empty_windows, total],
            expected,
            "{label}"
        );
        arms.push(
            json!({"policy": label, "presentation_windows_with_get": presentation_windows,
            "empty_windows_with_get": empty_windows, "total_gets": total}),
        );
    }

    let verifier = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
        Resolver::new(&issuer, Policy::Scheduled),
    ));
    let resolver = verifier.resolver.resolver();
    let mut lifecycle = Vec::new();
    for (slot, event, refresh, expected) in [
        (0, "initial", true, [true, false]),
        (1, "old_key_removed", false, [true, false]),
        (3, "refreshed", true, [false, true]),
        (6, "unavailable", false, [false, true]),
        (9, "maximum_age", false, [false, false]),
        (12, "recovered", true, [false, true]),
    ] {
        let old_challenge = format!("old-{slot}");
        let new_challenge = format!("new-{slot}");
        let old_proof = old.presentation(&issuer, &old_challenge, false).await?;
        let new_proof = new.presentation(&issuer, &new_challenge, false).await?;
        let old_proof = embedded_credential(&old_proof, &old_challenge, &verifier).await?;
        let new_proof = embedded_credential(&new_proof, &new_challenge, &verifier).await?;
        match event {
            "old_key_removed" | "recovered" => origin.publish(Some(new.document.clone())),
            "unavailable" => origin.publish(None),
            _ => (),
        }
        resolver.window.set(slot);
        let before = origin.requests();
        if slot % INTERVAL == 0 {
            assert_eq!(resolver.refresh().await.is_ok(), refresh);
        }
        let gets = origin.requests() - before;
        let decisions = [
            verify_embedded(&old_proof, None, &verifier).await.is_ok(),
            verify_embedded(&new_proof, None, &verifier).await.is_ok(),
        ];
        assert_eq!(decisions, expected, "{event}");
        assert_eq!(origin.requests() - before, gets);
        lifecycle.push(
            json!({"window": slot, "event": event, "old_key_accepted": decisions[0],
            "new_key_accepted": decisions[1], "refresh_attempts": gets,
            "refresh_succeeded": (gets > 0).then_some(refresh)}),
        );
    }

    assert!(
        !server.is_finished(),
        "fixture server ended during verification"
    );
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    let presentation_windows = workload.iter().flatten().count();
    println!(
        "{}",
        json!({"result":"pass", "transport":"loopback HTTP",
        "presentation_windows": presentation_windows, "empty_windows": workload.len() - presentation_windows,
        "refresh_interval_windows":INTERVAL, "cache_ttl_windows":INTERVAL,
        "scheduled_max_age_windows":MAX_SCHEDULED_AGE, "policies": arms, "key_lifecycle": lifecycle})
    );
    Ok(())
}
