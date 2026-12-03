use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use one_core::model::credential_schema::CredentialSchema;
use one_core::model::identifier::Identifier;
use one_core::model::interaction::InteractionType;
use one_core::model::key::Key;
use one_core::model::organisation::Organisation;
use one_core::model::proof::{ProofRole, ProofStateEnum};
use one_core::model::proof_schema::ProofSchema;
use one_core::provider::key_algorithm::KeyAlgorithm;
use one_core::provider::key_algorithm::ecdsa::Ecdsa;
use one_core::provider::key_algorithm::model::GeneratedKey;
use serde::Deserialize;
use serde_json::json;
use shared_types::DidValue;
use similar_asserts::assert_eq;
use standardized_types::jwk::PrivateJwk;
use uuid::Uuid;
use wiremock::http::Method;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::fixtures::jwt::signed_jwt;
use crate::fixtures::presentation::w3c_jwt_enveloped_presentation;
use crate::fixtures::{self, create_credential_schema_with_claims, create_proof_schema};
use crate::utils;
use crate::utils::context::TestContext;
use crate::utils::db_clients::proof_schemas::CreateProofInputSchema;

const VALID_LIST: &str = "uH4sIAAAAAAAA_-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIDOBobSVKsAQAAA";
const REVOKED_LIST: &str =
    "uH4sIAAAAAAAA_-3BIQEAAAACIKf5f5UzLEADAAAAAAAAAAAAAAAAAAAA5Gw3F1_NAEAAAA";

fn did_for_key(key: &GeneratedKey) -> DidValue {
    let multibase = key.key.public_key_as_multibase().unwrap();
    DidValue::from_did_url(&format!("did:key:{multibase}")).unwrap()
}

fn corrupt_compact_signature(token: &str) -> String {
    let signature_start = token.rfind('.').unwrap() + 1;
    let mut bytes = token.as_bytes().to_vec();
    bytes[signature_start] = if bytes[signature_start] == b'A' {
        b'B'
    } else {
        b'A'
    };
    String::from_utf8(bytes).unwrap()
}

async fn status_list_token(
    issuer_key: &GeneratedKey,
    issuer: &DidValue,
    url: &str,
    encoded_list: &str,
) -> String {
    signed_jwt(
        issuer_key,
        "ES256",
        None,
        Some(issuer.to_string()),
        Some(format!("{url}#list")),
        json!({
            "vc": {
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://w3c.github.io/vc-bitstring-status-list/contexts/v1.jsonld"
                ],
                "id": url,
                "type": ["VerifiableCredential", "BitstringStatusListCredential"],
                "issuer": issuer,
                "credentialSubject": {
                    "id": format!("{url}#list"),
                    "type": "BitstringStatusList",
                    "statusPurpose": "revocation",
                    "encodedList": encoded_list
                }
            }
        }),
        Some(url.to_owned()),
    )
    .await
}

async fn credential_token(
    issuer_key: &GeneratedKey,
    issuer: &DidValue,
    holder: &DidValue,
    status_url: &str,
) -> String {
    signed_jwt(
        issuer_key,
        "ES256",
        None,
        Some(issuer.to_string()),
        Some(holder.to_string()),
        json!({
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential"],
                "credentialSubject": {
                    "id": holder,
                    "cat1": "CAT1"
                },
                "credentialStatus": {
                    "id": format!("{status_url}#1"),
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListCredential": status_url,
                    "statusListIndex": "1"
                }
            }
        }),
        None,
    )
    .await
}

async fn no_status_credential_token(
    issuer_key: &GeneratedKey,
    issuer: &DidValue,
    holder: &DidValue,
) -> String {
    signed_jwt(
        issuer_key,
        "ES256",
        None,
        Some(issuer.to_string()),
        Some(holder.to_string()),
        json!({
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential"],
                "credentialSubject": {
                    "id": holder,
                    "cat1": "CAT1"
                }
            }
        }),
        None,
    )
    .await
}

#[expect(clippy::too_many_arguments)]
async fn submit(
    context: &TestContext,
    organisation: &Organisation,
    verifier_identifier: &Identifier,
    verifier_key: &Key,
    credential_schema: &CredentialSchema,
    proof_schema: &ProofSchema,
    holder_key: &GeneratedKey,
    holder: &DidValue,
    credential: String,
    expected_nonce: &str,
    presented_nonce: &str,
    corrupt_presentation: bool,
) -> (u16, ProofStateEnum) {
    let interaction_data = json!({
        "nonce": expected_nonce,
        "dcql_query": {
            "credentials": [{
                "claims": [{
                    "id": proof_schema.input_schemas.as_ref().unwrap()[0]
                        .claim_schemas.as_ref().unwrap()[0].schema.id,
                    "path": ["credentialSubject", "cat1"],
                    "required": true
                }],
                "id": credential_schema.schema_id().await.unwrap(),
                "format": "jwt_vc_json",
                "meta": {
                    "type_values": [["https://www.w3.org/2018/credentials#VerifiableCredential"]]
                }
            }]
        },
        "client_id": "procivis-promotion-control",
        "client_id_scheme": "redirect_uri",
        "response_uri": "https://verifier.invalid/response"
    });

    let interaction = fixtures::create_interaction(
        &context.db.db_conn,
        interaction_data.to_string().as_bytes(),
        organisation,
        InteractionType::Verification,
    )
    .await;
    let proof = fixtures::create_proof(
        &context.db.db_conn,
        verifier_identifier,
        Some(proof_schema),
        ProofStateEnum::Pending,
        ProofRole::Verifier,
        "OPENID4VP_FINAL1",
        Some(&interaction),
        Some(verifier_key),
        None,
        None,
    )
    .await;

    let mut presentation = w3c_jwt_enveloped_presentation(
        holder_key,
        "ES256",
        vec![credential],
        holder.clone(),
        holder.clone(),
        Some(presented_nonce.to_owned()),
    )
    .await;
    if corrupt_presentation {
        presentation = corrupt_compact_signature(&presentation);
    }

    let vp_token = json!({
        credential_schema.schema_id().await.unwrap(): [presentation]
    });
    let response = utils::client()
        .post(format!(
            "{}/ssi/openid4vp/final-1.0/response",
            context.config.app.core_base_url
        ))
        .form(&[
            ("vp_token", vp_token.to_string()),
            ("state", interaction.id.to_string()),
        ])
        .send()
        .await
        .unwrap();

    let stored = fixtures::get_proof(&context.db.db_conn, &proof.id).await;
    (response.status().as_u16(), stored.state)
}

#[tokio::test]
async fn procivis_nonce_bound_presentation_reaches_native_bitstring_cache() {
    let status_server = MockServer::start().await;
    let (context, organisation, _, verifier_identifier, verifier_key) =
        TestContext::new_with_did(None).await;
    let claim_id = Uuid::new_v4();
    let claims = vec![(claim_id, "cat1", true, "STRING", false)];
    let credential_schema = create_credential_schema_with_claims(
        &context.db.db_conn,
        "VC unlinkability presentation control",
        &organisation,
        true,
        &claims,
    )
    .await;
    let proof_schema = create_proof_schema(
        &context.db.db_conn,
        "VC unlinkability presentation control",
        &organisation,
        &[CreateProofInputSchema::from((
            &claims[..],
            &credential_schema,
        ))],
    )
    .await;

    let issuer_key = Ecdsa.generate_key().unwrap();
    let issuer = did_for_key(&issuer_key);
    let holder_key = Ecdsa.generate_key().unwrap();
    let holder = did_for_key(&holder_key);

    let valid_url = format!("{}/status/valid", status_server.uri());
    let revoked_url = format!("{}/status/revoked", status_server.uri());
    let bad_list_url = format!("{}/status/bad-list-signature", status_server.uri());
    let wrong_nonce_url = format!("{}/status/wrong-nonce", status_server.uri());
    let bad_vp_url = format!("{}/status/bad-vp-signature", status_server.uri());

    let valid_list = status_list_token(&issuer_key, &issuer, &valid_url, VALID_LIST).await;
    let revoked_list = status_list_token(&issuer_key, &issuer, &revoked_url, REVOKED_LIST).await;
    let bad_list = corrupt_compact_signature(
        &status_list_token(&issuer_key, &issuer, &bad_list_url, VALID_LIST).await,
    );

    for (path_value, body, expected) in [
        ("/status/valid", valid_list, 1),
        ("/status/revoked", revoked_list, 1),
        ("/status/bad-list-signature", bad_list, 1),
    ] {
        Mock::given(method(Method::GET))
            .and(path(path_value))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/jwt")
                    .set_body_bytes(body.into_bytes()),
            )
            .expect(expected)
            .mount(&status_server)
            .await;
    }

    let valid_credential = credential_token(&issuer_key, &issuer, &holder, &valid_url).await;
    let revoked_credential = credential_token(&issuer_key, &issuer, &holder, &revoked_url).await;
    let bad_list_credential = credential_token(&issuer_key, &issuer, &holder, &bad_list_url).await;
    let wrong_nonce_credential =
        credential_token(&issuer_key, &issuer, &holder, &wrong_nonce_url).await;
    let bad_vp_credential = credential_token(&issuer_key, &issuer, &holder, &bad_vp_url).await;

    let valid_cold = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        valid_credential.clone(),
        "fresh-nonce-1",
        "fresh-nonce-1",
        false,
    )
    .await;
    let valid_warm = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        valid_credential,
        "fresh-nonce-2",
        "fresh-nonce-2",
        false,
    )
    .await;
    let revoked = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        revoked_credential,
        "fresh-nonce-3",
        "fresh-nonce-3",
        false,
    )
    .await;
    let bad_list_signature = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        bad_list_credential,
        "fresh-nonce-4",
        "fresh-nonce-4",
        false,
    )
    .await;
    let wrong_nonce = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        wrong_nonce_credential,
        "fresh-nonce-5",
        "wrong-nonce",
        false,
    )
    .await;
    let bad_vp_signature = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        bad_vp_credential,
        "fresh-nonce-6",
        "fresh-nonce-6",
        true,
    )
    .await;

    assert_eq!(valid_cold, (200, ProofStateEnum::Accepted));
    assert_eq!(valid_warm, (200, ProofStateEnum::Accepted));
    for (status, state) in [
        &revoked,
        &bad_list_signature,
        &wrong_nonce,
        &bad_vp_signature,
    ] {
        assert_eq!(*state, ProofStateEnum::Error);
        assert!(*status >= 400);
    }

    let request_paths: Vec<String> = status_server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|request| request.url.path().to_owned())
        .collect();
    assert_eq!(
        request_paths,
        vec![
            "/status/valid".to_owned(),
            "/status/revoked".to_owned(),
            "/status/bad-list-signature".to_owned(),
        ]
    );

    println!(
        "VC_UNLINKABILITY_RESULT={}",
        json!({
            "schema": "vc-unlinkability-procivis-presentation-control/v1",
            "result": "pass",
            "upstreamCommit": "39b5ea6da7fad0c36b3724e04eaa40009c9b7492",
            "nativeEndpoint": "/ssi/openid4vp/final-1.0/response",
            "protocol": "OPENID4VP_FINAL1",
            "profile": "legacy JWT VC/VP accepted by pinned implementation",
            "validCold": {"httpStatus": valid_cold.0, "proofState": "ACCEPTED"},
            "validWarmFreshPresentation": {
                "httpStatus": valid_warm.0,
                "proofState": "ACCEPTED",
                "newNonce": true,
                "additionalStatusGets": 0
            },
            "revoked": {"httpStatus": revoked.0, "proofState": "ERROR"},
            "wrongStatusListSignature": {
                "httpStatus": bad_list_signature.0,
                "proofState": "ERROR"
            },
            "wrongNonce": {
                "httpStatus": wrong_nonce.0,
                "proofState": "ERROR",
                "statusGets": 0
            },
            "wrongPresentationSignature": {
                "httpStatus": bad_vp_signature.0,
                "proofState": "ERROR",
                "statusGets": 0
            },
            "originRequestPaths": request_paths,
            "nativeCache": true,
            "wrapperStatusFetch": false
        })
    );
}

#[tokio::test]
async fn procivis_common_corpus_presentation_phase() {
    let corpus_dir =
        PathBuf::from(env::var("VC_COMMON_CORPUS_DIR").expect("VC_COMMON_CORPUS_DIR is required"));
    let phase = env::var("VC_COMMON_PHASE").expect("VC_COMMON_PHASE is required");
    let run_id = env::var("VC_COMMON_RUN_ID").expect("VC_COMMON_RUN_ID is required");
    let correlation_id =
        env::var("VC_COMMON_CORRELATION_ID").expect("VC_COMMON_CORRELATION_ID is required");
    let descriptor: serde_json::Value = serde_json::from_slice(
        &fs::read(corpus_dir.join("corpus.json")).expect("read common corpus descriptor"),
    )
    .expect("parse common corpus descriptor");
    assert_eq!(
        descriptor["classification"],
        "generated-admission-fixture-not-research-evidence"
    );
    let credential_relative = if phase == "reissued" {
        descriptor["credentials"][0]["reissued"]["representations"]["legacy_vc_claim_jwt"]["path"]
            .as_str()
            .expect("common reissued credential path")
    } else {
        descriptor["credentials"][0]["initial"]["representations"]["legacy_vc_claim_jwt"]["path"]
            .as_str()
            .expect("common initial credential path")
    };
    let credential = fs::read_to_string(corpus_dir.join(credential_relative))
        .expect("read common credential")
        .trim()
        .to_owned();

    let (context, organisation, _, verifier_identifier, verifier_key) =
        TestContext::new_with_did(None).await;
    let claim_id = Uuid::new_v4();
    let claims = vec![(claim_id, "cat1", true, "STRING", false)];
    let credential_schema = create_credential_schema_with_claims(
        &context.db.db_conn,
        "VC unlinkability common corpus control",
        &organisation,
        true,
        &claims,
    )
    .await;
    let proof_schema = create_proof_schema(
        &context.db.db_conn,
        "VC unlinkability common corpus control",
        &organisation,
        &[CreateProofInputSchema::from((
            &claims[..],
            &credential_schema,
        ))],
    )
    .await;
    let holder_jwk_path =
        env::var("VC_COMMON_HOLDER_JWK").expect("VC_COMMON_HOLDER_JWK is required");
    let holder_jwk: PrivateJwk =
        serde_json::from_slice(&fs::read(holder_jwk_path).expect("read common holder private JWK"))
            .expect("parse common holder private JWK");
    let holder_key = Ecdsa.parse_private_jwk(holder_jwk).unwrap();
    let holder = DidValue::from_did_url(
        descriptor["holder_profile"]["did"]
            .as_str()
            .expect("common holder DID"),
    )
    .unwrap();
    let nonce = format!("common-corpus-{}", Uuid::new_v4());
    let result = submit(
        &context,
        &organisation,
        &verifier_identifier,
        &verifier_key,
        &credential_schema,
        &proof_schema,
        &holder_key,
        &holder,
        credential,
        &nonce,
        &nonce,
        false,
    )
    .await;

    let expected_accept = matches!(phase.as_str(), "issued" | "reissued");
    if expected_accept {
        assert_eq!(result, (200, ProofStateEnum::Accepted));
    } else {
        assert_eq!(result.1, ProofStateEnum::Error);
        assert!(result.0 >= 400);
    }

    println!(
        "VC_UNLINKABILITY_COMMON_RESULT={}",
        json!({
            "schema": "vc-unlinkability-procivis-common-corpus-phase/v1",
            "classification": "single-stack-plaintext-admission-control-not-research-evidence",
            "upstreamCommit": "39b5ea6da7fad0c36b3724e04eaa40009c9b7492",
            "nativeEndpoint": "/ssi/openid4vp/final-1.0/response",
            "protocol": "OPENID4VP_FINAL1",
            "profile": "common legacy vc-claim JWT representation",
            "runId": run_id,
            "correlationId": correlation_id,
            "correlationTransport": "local-test-output-only-not-sent-to-origin",
            "phase": phase,
            "httpStatus": result.0,
            "proofState": if result.1 == ProofStateEnum::Accepted { "ACCEPTED" } else { "ERROR" },
            "decision": if result.1 == ProofStateEnum::Accepted { "accept" } else { "reject" },
            "freshNonce": true,
            "wrapperStatusFetch": false
        })
    );
}

#[derive(Debug, Deserialize)]
struct SignedPilotWindow {
    window: usize,
    window_id: String,
    condition: String,
    lifecycle_phase: String,
    planned_window_start_seconds: f64,
    planned_window_end_seconds: f64,
    planned_action_offset_seconds: Option<f64>,
    credential_id: Option<String>,
}

fn epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_secs_f64()
}

async fn wait_until_epoch(target: f64) {
    let remaining = target - epoch_seconds();
    if remaining > 0.0 {
        tokio::time::sleep(Duration::from_secs_f64(remaining)).await;
    }
}

#[tokio::test]
async fn procivis_signed_randomized_native_cache_pilot() {
    let corpus_dir = PathBuf::from(
        env::var("VC_SIGNED_CORPUS_DIR").expect("VC_SIGNED_CORPUS_DIR is required"),
    );
    let ground_truth_path = PathBuf::from(
        env::var("VC_SIGNED_GROUND_TRUTH").expect("VC_SIGNED_GROUND_TRUTH is required"),
    );
    let run_id = env::var("VC_SIGNED_RUN_ID").expect("VC_SIGNED_RUN_ID is required");
    let start_epoch: f64 = env::var("VC_SIGNED_START_EPOCH")
        .expect("VC_SIGNED_START_EPOCH is required")
        .parse()
        .expect("VC_SIGNED_START_EPOCH must be a number");
    let descriptor: serde_json::Value = serde_json::from_slice(
        &fs::read(corpus_dir.join("corpus.json")).expect("read signed-pilot corpus descriptor"),
    )
    .expect("parse signed-pilot corpus descriptor");
    let windows: Vec<SignedPilotWindow> = fs::read_to_string(&ground_truth_path)
        .expect("read signed pilot ground truth")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse signed pilot window"))
        .collect();
    assert_eq!(windows.len(), 36);
    let credential_ids: Vec<String> = windows
        .iter()
        .filter(|window| window.condition == "presentation_status")
        .map(|window| window.credential_id.clone().expect("status credential id"))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(credential_ids.len(), 4);

    let cache_config = r#"
cacheEntities:
  STATUS_LIST_CREDENTIAL:
    cacheType: DB
    refreshAfter: 300
    cacheRefreshTimeout: 86400
    cacheSize: 1000
"#;
    let (context, organisation, _, verifier_identifier, verifier_key) =
        TestContext::new_with_did(Some(cache_config.to_string())).await;
    let claim_id = Uuid::new_v4();
    let claims = vec![(claim_id, "cat1", true, "STRING", false)];
    let credential_schema = create_credential_schema_with_claims(
        &context.db.db_conn,
        "VC unlinkability signed randomized native-cache pilot",
        &organisation,
        true,
        &claims,
    )
    .await;
    let proof_schema = create_proof_schema(
        &context.db.db_conn,
        "VC unlinkability signed randomized native-cache pilot",
        &organisation,
        &[CreateProofInputSchema::from((
            &claims[..],
            &credential_schema,
        ))],
    )
    .await;
    let holder_jwk_path =
        env::var("VC_COMMON_HOLDER_JWK").expect("VC_COMMON_HOLDER_JWK is required");
    let holder_jwk: PrivateJwk =
        serde_json::from_slice(&fs::read(holder_jwk_path).expect("read holder private JWK"))
            .expect("parse holder private JWK");
    let holder_key = Ecdsa.parse_private_jwk(holder_jwk).unwrap();
    let holder = DidValue::from_did_url(
        descriptor["holder_profile"]["did"]
            .as_str()
            .expect("common holder DID"),
    )
    .unwrap();
    let no_status = no_status_credential_token(&holder_key, &holder, &holder).await;

    for window in windows {
        wait_until_epoch(start_epoch + window.planned_window_start_seconds).await;
        let mut result: Option<(u16, ProofStateEnum)> = None;
        let mut action_started_epoch: Option<f64> = None;
        let mut action_completed_epoch: Option<f64> = None;
        let mut action_duration_ms: Option<f64> = None;
        let mut schedule_lateness_ms: Option<f64> = None;
        if window.condition != "null" {
            let action_offset = window
                .planned_action_offset_seconds
                .expect("presentation window action offset");
            let target = start_epoch + action_offset;
            wait_until_epoch(target).await;
            let action_started = epoch_seconds();
            let timer = Instant::now();
            action_started_epoch = Some(action_started);
            schedule_lateness_ms = Some(((action_started - target).max(0.0) * 1000.0).round() / 1000.0);
            let credential = if window.condition == "presentation_status" {
                let identifier = window.credential_id.as_ref().expect("status credential id");
                let ordinal = credential_ids
                    .iter()
                    .position(|value| value == identifier)
                    .expect("credential ordinal");
                let generation = if window.lifecycle_phase == "reissued" {
                    "reissued"
                } else {
                    "initial"
                };
                let relative = descriptor["credentials"][ordinal][generation]["representations"]
                    ["legacy_vc_claim_jwt"]["path"]
                    .as_str()
                    .expect("legacy credential path");
                fs::read_to_string(corpus_dir.join(relative))
                    .expect("read signed pilot credential")
                    .trim()
                    .to_owned()
            } else {
                no_status.clone()
            };
            let nonce = format!("signed-pilot-{}-{}", window.window, Uuid::new_v4());
            result = Some(
                submit(
                    &context,
                    &organisation,
                    &verifier_identifier,
                    &verifier_key,
                    &credential_schema,
                    &proof_schema,
                    &holder_key,
                    &holder,
                    credential,
                    &nonce,
                    &nonce,
                    false,
                )
                .await,
            );
            action_completed_epoch = Some(epoch_seconds());
            action_duration_ms = Some((timer.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0);
        }
        let (http_status, proof_state, decision) = match result {
            Some((status, ProofStateEnum::Accepted)) => (Some(status), Some("ACCEPTED"), Some("accept")),
            Some((status, _)) => (Some(status), Some("ERROR"), Some("reject")),
            None => (None, None, None),
        };
        println!(
            "VC_UNLINKABILITY_SIGNED_WINDOW={}",
            json!({
                "schema": "vc-unlinkability.procivis-signed-pilot-window/v1",
                "run_id": run_id,
                "window": window.window,
                "window_id": window.window_id,
                "condition": window.condition,
                "lifecycle_phase": window.lifecycle_phase,
                "planned_window_start_seconds": window.planned_window_start_seconds,
                "planned_window_end_seconds": window.planned_window_end_seconds,
                "planned_action_offset_seconds": window.planned_action_offset_seconds,
                "window_start_epoch": start_epoch + window.planned_window_start_seconds,
                "window_end_epoch": start_epoch + window.planned_window_end_seconds,
                "action_started_epoch": action_started_epoch,
                "action_completed_epoch": action_completed_epoch,
                "action_duration_ms": action_duration_ms,
                "schedule_lateness_ms": schedule_lateness_ms,
                "http_status": http_status,
                "proof_state": proof_state,
                "decision": decision,
                "fresh_nonce": window.condition != "null",
            })
        );
    }
}
