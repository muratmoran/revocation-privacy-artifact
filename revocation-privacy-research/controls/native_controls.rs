//! Component controls for the pinned SpruceID adapter, using synthetic inputs.

use std::{
    cell::Cell,
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, TcpListener},
    rc::Rc,
    time::Duration,
};

use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::{AnySuite, CryptographicSuite, ProofOptions};
use ssi_dids::{resolution, DIDJWK, DIDResolver, DIDWeb, VerificationMethodDIDResolver, DID};
use ssi_jwk::JWK;
use ssi_status::{
    bitstring_status_list::{
        BitstringStatusListCredential, StatusList, StatusPurpose, StatusSize, TimeToLive,
    },
    client::{Cached, MaybeCached, ProviderError, TypedStatusMapProvider},
    EncodedStatusMap, FromBytes, StatusMap,
};
use ssi_verification_methods::{ReferenceOrOwned, SingleSecretSigner};

fn bitstring(ttl: TimeToLive) -> StatusList {
    StatusList::from_bytes(vec![0; 16_384], ttl)
        .to_credential_subject(None, StatusPurpose::Revocation)
        .decode()
        .unwrap()
}

#[test]
fn bitstring_decoder_preserves_explicit_ttl_and_supplies_default() {
    assert_eq!(
        bitstring(TimeToLive::default()).time_to_live(),
        Some(Duration::from_secs(300))
    );
    assert_eq!(
        bitstring(TimeToLive(1_000)).time_to_live(),
        Some(Duration::from_secs(1))
    );
}

async fn signed_bitstring(ttl: u64) -> Vec<u8> {
    let key: JWK = serde_json::from_str(include_str!("../fixtures/test-secret-key.jwk")).unwrap();
    let did_url = DIDJWK::generate_url(&key.to_public());
    let issuer = did_url.as_str().split_once('#').unwrap().0;
    let resolver = VerificationMethodDIDResolver::new(DIDJWK);
    let signer = SingleSecretSigner::new(key.clone()).into_local();
    let method = ReferenceOrOwned::Reference(did_url.clone().into());
    let suite = AnySuite::pick(&key, Some(&method)).unwrap();
    let credential = BitstringStatusListCredential::new(
        Some("https://fixture.invalid/status".parse().unwrap()),
        bitstring(TimeToLive(ttl)).to_credential_subject(None, StatusPurpose::Revocation),
    );
    let mut value = serde_json::to_value(credential).unwrap();
    value["issuer"] = serde_json::json!(issuer);
    value["validFrom"] = serde_json::json!("2026-01-01T00:00:00Z");
    value["validUntil"] = serde_json::json!("2035-01-01T00:00:00Z");
    let credential: BitstringStatusListCredential = serde_json::from_value(value).unwrap();
    let opts = ProofOptions::from_method(method);
    let signed = suite.sign(credential, &resolver, &signer, opts).await.unwrap();
    serde_json::to_vec(&signed).unwrap()
}

async fn verify_bitstring(bytes: &[u8]) -> Result<StatusList, ProviderError> {
    let verifier =
        VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
    let encoded = BitstringStatusListCredential::from_bytes(
        bytes,
        "application/vc+ld+json",
        &verifier,
    )
    .await
    .map_err(|error| ProviderError::Encoded(error.to_string()))?;
    encoded
        .decode()
        .map_err(|error| ProviderError::Decoding(error.to_string()))
}

#[tokio::test]
async fn verifier_reads_lifetime_from_a_signed_status_list() {
    for ttl in [1_000, 30_000] {
        let bytes = signed_bitstring(ttl).await;
        let received = verify_bitstring(&bytes).await.unwrap();
        assert_eq!(received.time_to_live(), Some(Duration::from_millis(ttl)));

        let mut altered: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        altered["credentialSubject"]["ttl"] = serde_json::json!(ttl + 1);
        assert!(verify_bitstring(&serde_json::to_vec(&altered).unwrap()).await.is_err());
    }
}

struct SignedListSource {
    bytes: Vec<u8>,
    reads: Rc<Cell<usize>>,
}

impl TypedStatusMapProvider<String, BitstringStatusListCredential> for SignedListSource {
    async fn get_typed(&self, _: &String) -> Result<MaybeCached<StatusList>, ProviderError> {
        self.reads.set(self.reads.get() + 1);
        verify_bitstring(&self.bytes).await.map(MaybeCached::NotCached)
    }
}

#[tokio::test]
async fn signed_lifetime_controls_uncapped_cache_refresh() {
    let key = String::from("test-status-list");
    let short_reads = Rc::new(Cell::new(0));
    let long_reads = Rc::new(Cell::new(0));
    let short = Cached::new(
        SignedListSource {
            bytes: signed_bitstring(1_000).await,
            reads: short_reads.clone(),
        },
        None,
    );
    let long = Cached::new(
        SignedListSource {
            bytes: signed_bitstring(30_000).await,
            reads: long_reads.clone(),
        },
        None,
    );
    for cache in [&short, &long] {
        cache.get_typed(&key).await.unwrap();
    }
    assert_eq!((short_reads.get(), long_reads.get()), (1, 1));

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!((short_reads.get(), long_reads.get()), (1, 1));
    for cache in [&short, &long] {
        cache.get_typed(&key).await.unwrap();
    }
    assert_eq!((short_reads.get(), long_reads.get()), (2, 1));
}

struct FixtureList {
    ttl: TimeToLive,
    status: Rc<Cell<u8>>,
    reads: Rc<Cell<usize>>,
}

impl TypedStatusMapProvider<String, BitstringStatusListCredential> for FixtureList {
    async fn get_typed(&self, _: &String) -> Result<MaybeCached<StatusList>, ProviderError> {
        self.reads.set(self.reads.get() + 1);
        let mut list = bitstring(self.ttl);
        list.set(StatusSize::DEFAULT, 0, self.status.get()).unwrap();
        Ok(MaybeCached::NotCached(list))
    }
}

#[tokio::test]
async fn cached_provider_reuses_fresh_list_and_applies_verifier_cap() {
    let key = String::from("test-status-list");
    let status = Rc::new(Cell::new(0));
    let reads_uncapped = Rc::new(Cell::new(0));
    let reads_capped = Rc::new(Cell::new(0));
    let uncapped = Cached::new(
        FixtureList {
            ttl: TimeToLive(30_000),
            status: status.clone(),
            reads: reads_uncapped.clone(),
        },
        None,
    );
    let capped = Cached::new(
        FixtureList {
            ttl: TimeToLive(30_000),
            status: status.clone(),
            reads: reads_capped.clone(),
        },
        Some(Duration::from_millis(500)),
    );

    uncapped.get_typed(&key).await.unwrap();
    capped.get_typed(&key).await.unwrap();
    status.set(1);
    let old_uncapped = uncapped.get_typed(&key).await.unwrap();
    let old_capped = capped.get_typed(&key).await.unwrap();
    assert_eq!(old_uncapped.get(StatusSize::DEFAULT, 0), Some(0));
    assert_eq!(old_capped.get(StatusSize::DEFAULT, 0), Some(0));
    assert_eq!((reads_uncapped.get(), reads_capped.get()), (1, 1));

    tokio::time::sleep(Duration::from_millis(650)).await;
    assert_eq!((reads_uncapped.get(), reads_capped.get()), (1, 1));
    let still_cached = uncapped.get_typed(&key).await.unwrap();
    let refreshed = capped.get_typed(&key).await.unwrap();
    assert_eq!(still_cached.get(StatusSize::DEFAULT, 0), Some(0));
    assert_eq!(refreshed.get(StatusSize::DEFAULT, 0), Some(1));
    assert_eq!((reads_uncapped.get(), reads_capped.get()), (1, 2));
}

#[tokio::test]
async fn stock_resolver_reads_a_loopback_did_document() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let did = format!("did:web:127.0.0.1%3A{}", listener.local_addr().unwrap().port());
    let document = serde_json::json!({"@context": "https://www.w3.org/ns/did/v1", "id": did})
        .to_string();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut request = BufReader::new(&mut stream);
        let mut line = String::new();
        request.read_line(&mut line).unwrap();
        assert_eq!(line.trim_end(), "GET /.well-known/did.json HTTP/1.1");
        loop {
            line.clear();
            let count = request.read_line(&mut line).unwrap();
            assert_ne!(count, 0, "request ended before the HTTP header terminator");
            if line == "\r\n" {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            document.len(),
            document,
        )
        .unwrap();
    });

    let resolved = tokio::time::timeout(Duration::from_secs(5), DIDWeb.resolve(DID::new(&did).unwrap()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.document.document().id.as_str(), did);
    server.join().unwrap();
}

#[tokio::test]
async fn stock_resolver_rejects_non_local_ipv4_literal() {
    let did = DID::new("did:web:192.0.2.1").unwrap();
    let error = DIDWeb.resolve(did).await.unwrap_err();
    assert!(matches!(error, resolution::Error::InvalidMethodSpecificId(_)));
}
