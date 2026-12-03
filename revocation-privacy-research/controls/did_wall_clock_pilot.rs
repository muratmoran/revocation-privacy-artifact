//! Extension staged under the retained logical-window control to reuse its fixtures.

use super::*;
use tokio::time::{sleep_until, Instant};

struct TimedOrigin {
    document: Mutex<Vec<u8>>,
    arrivals: Mutex<Vec<Instant>>,
}

impl TimedOrigin {
    async fn serve(&self, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            timeout(Duration::from_secs(5), self.respond(BufReader::new(stream))).await??;
        }
    }

    async fn respond(&self, mut stream: BufReader<tokio::net::TcpStream>) -> Result<()> {
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        let arrival = Instant::now();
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
        self.arrivals.lock().unwrap().push(arrival);
        let document = self.document.lock().unwrap().clone();
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Type: {DID_MEDIA}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", document.len());
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(&document).await?;
        stream.shutdown().await?;
        Ok(())
    }

    fn take_arrivals(&self) -> Vec<Instant> {
        std::mem::take(&mut *self.arrivals.lock().unwrap())
    }
}

struct TimedResolver<'a> {
    issuer: &'a str,
    policy: Policy,
    period: Duration,
    copy: RefCell<Option<(Instant, DidOutput)>>,
    proof_fetches: Cell<usize>,
}

impl TimedResolver<'_> {
    async fn refresh(&self) -> Result<DidOutput, resolution::Error> {
        let did = DID::new(self.issuer).expect("fixture issuer DID");
        let output = DIDWeb.resolve(did).await?;
        if output.document.document().id.as_str() != self.issuer {
            return Err(resolution::Error::NotFound);
        }
        let document = DidOutput::new(
            output.document.to_bytes(),
            output.document_metadata,
            output.metadata,
        );
        self.copy.replace(Some((Instant::now(), document.clone())));
        Ok(document)
    }

    fn fresh(&self, age: Duration) -> Option<DidOutput> {
        let copy = self.copy.borrow();
        let (loaded, document) = copy.as_ref()?;
        (loaded.elapsed() < age).then(|| document.clone())
    }
}

impl DIDResolver for TimedResolver<'_> {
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
        match self.policy {
            Policy::Scheduled => self
                .fresh(self.period * 2)
                .ok_or(resolution::Error::NotFound),
            Policy::Cache => {
                if let Some(copy) = self.fresh(self.period) {
                    return Ok(copy);
                }
                self.proof_fetches.set(self.proof_fetches.get() + 1);
                self.refresh().await
            }
            Policy::Direct => {
                self.proof_fetches.set(self.proof_fetches.get() + 1);
                DIDWeb.resolve_representation(did, options).await
            }
        }
    }
}

type TimedVerifier<'a> = VerificationParameters<
    VerificationMethodDIDResolver<TimedResolver<'a>, ssi_verification_methods::AnyMethod>,
>;

async fn check_timed_credential(
    embedded: &[u8],
    status_list: Option<&StatusList>,
    verifier: &TimedVerifier<'_>,
) -> Result<()> {
    if let Some(list) = status_list {
        let entries = AnyEntrySet::from_bytes(embedded, VC_MEDIA, verifier).await?;
        let entry = entries
            .get_entry(StatusPurpose::Revocation)
            .context("missing status entry")?;
        assert_eq!(entry.status_list_url().as_str(), STATUS_URL);
        assert_eq!(list.get_entry(&entry)?, Some(0));
    } else {
        let credential = ssi_data_integrity::from_json_slice::<JsonCredential, AnySuite>(embedded)?;
        ensure!(
            credential.verify(verifier).await?.is_ok(),
            "timed issuer proof failed"
        );
    }
    Ok(())
}

fn relative_us(timestamp: Instant, start: Instant) -> i64 {
    if timestamp >= start {
        timestamp.duration_since(start).as_micros() as i64
    } else {
        -(start.duration_since(timestamp).as_micros() as i64)
    }
}

fn policy(label: &str) -> Policy {
    match label {
        "direct" => Policy::Direct,
        "cache" => Policy::Cache,
        "scheduled" => Policy::Scheduled,
        _ => panic!("unknown policy {label}"),
    }
}

struct TimedWorkload {
    window: Duration,
    period: Duration,
    presentation_offset: Duration,
    windows: Vec<Option<(String, bool, Vec<u8>)>>,
}

impl TimedWorkload {
    async fn run(
        &self,
        label: &str,
        issuer: &str,
        phase_ms: u64,
        list: &StatusList,
        origin: &TimedOrigin,
    ) -> Result<Value> {
        let holder = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
            Resolver::new(issuer, Policy::Direct),
        ));
        let policy = policy(label);
        let verifier = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
            TimedResolver {
                issuer,
                policy,
                period: self.period,
                copy: RefCell::new(None),
                proof_fetches: Cell::new(0),
            },
        ));
        let resolver = verifier.resolver.resolver();
        if policy == Policy::Scheduled {
            resolver.refresh().await?;
        }
        let bootstrap_gets = origin.take_arrivals().len();
        assert_eq!(bootstrap_gets, usize::from(policy == Policy::Scheduled));
        let start = Instant::now() + Duration::from_millis(10);
        let end = start + self.window * self.windows.len() as u32;
        let refresh = async {
            let mut starts = Vec::new();
            if policy == Policy::Scheduled {
                let mut tick = start + Duration::from_millis(phase_ms);
                while tick < end {
                    sleep_until(tick).await;
                    starts.push(relative_us(Instant::now(), start));
                    resolver.refresh().await?;
                    tick += self.period;
                }
            }
            Ok::<_, anyhow::Error>(starts)
        };
        let prove = async {
            let mut finished = Vec::new();
            for (slot, presentation) in self.windows.iter().enumerate() {
                let Some((challenge, has_status, bytes)) = presentation else {
                    continue;
                };
                let opening = start + self.window * slot as u32;
                sleep_until(opening + self.presentation_offset).await;
                let embedded = embedded_credential(bytes, challenge, &holder).await?;
                check_timed_credential(&embedded, has_status.then_some(list), &verifier).await?;
                let completed_at = Instant::now();
                ensure!(
                    completed_at < opening + self.window,
                    "{label} proof crossed window {slot}"
                );
                finished.push(relative_us(completed_at, start));
            }
            sleep_until(end).await;
            Ok::<_, anyhow::Error>(finished)
        };
        let (refresh_starts, completed_proofs) = tokio::try_join!(refresh, prove)?;
        let proof_fetches = resolver.proof_fetches.get();
        let arrivals: Vec<_> = origin
            .take_arrivals()
            .into_iter()
            .map(|when| relative_us(when, start))
            .collect();
        assert_eq!(arrivals.len(), refresh_starts.len() + proof_fetches);
        if policy == Policy::Scheduled {
            assert_eq!(proof_fetches, 0);
        }
        Ok(
            json!({"policy": label, "bootstrap_gets": bootstrap_gets, "proof_path_fetches": proof_fetches,
            "origin_arrival_us": arrivals, "refresh_start_us": refresh_starts, "proof_completed_us": completed_proofs}),
        )
    }
}

async fn compare_removal(
    issuer: &str,
    old: &IssuerKey,
    new: &IssuerKey,
    origin: &TimedOrigin,
) -> Result<Vec<Value>> {
    let mut proofs = Vec::new();
    for slot in 0..=3 {
        let old_challenge = format!("old-removal-{slot}");
        let new_challenge = format!("new-removal-{slot}");
        proofs.push((
            old.presentation(issuer, &old_challenge, false).await?,
            old_challenge,
            new.presentation(issuer, &new_challenge, false).await?,
            new_challenge,
        ));
    }
    let mut observations = Vec::new();
    for label in ["direct", "cache", "scheduled"] {
        *origin.document.lock().unwrap() = old.document.clone();
        let policy = policy(label);
        let verifier = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(
            Resolver::new(issuer, policy),
        ));
        let resolver = verifier.resolver.resolver();
        for (slot, (old_vp, old_challenge, new_vp, new_challenge)) in proofs.iter().enumerate() {
            resolver.window.set(slot);
            if slot == 1 {
                *origin.document.lock().unwrap() = new.document.clone();
            }
            if policy == Policy::Scheduled && slot % INTERVAL == 0 {
                resolver.refresh().await?;
            }
            let before_proofs = origin.take_arrivals().len();
            let old_credential = embedded_credential(old_vp, old_challenge, &verifier).await?;
            let new_credential = embedded_credential(new_vp, new_challenge, &verifier).await?;
            let old_accepted = verify_embedded(&old_credential, None, &verifier)
                .await
                .is_ok();
            let new_accepted = verify_embedded(&new_credential, None, &verifier)
                .await
                .is_ok();
            let first_updated_check = if policy == Policy::Direct {
                1
            } else {
                INTERVAL
            };
            assert_eq!(
                [old_accepted, new_accepted],
                [slot < first_updated_check, slot >= first_updated_check],
                "{label} window {slot}"
            );
            let proof_gets = origin.take_arrivals().len();
            if policy == Policy::Scheduled {
                assert_eq!(proof_gets, 0);
            }
            observations.push(json!({"policy": label, "window": slot, "old_key_accepted": old_accepted,
                "new_key_accepted": new_accepted, "scheduled_gets": before_proofs, "proof_gets": proof_gets}));
        }
    }
    Ok(observations)
}

#[tokio::test]
async fn randomized_wall_clock_and_matched_key_removal() -> Result<()> {
    timeout(Duration::from_secs(120), run_pilot()).await?
}

async fn run_pilot() -> Result<()> {
    let plan: Value = serde_json::from_slice(include_bytes!("did-wall-clock-pilot-inputs.json"))?;
    let window = Duration::from_millis(plan["window_ms"].as_u64().context("window duration")?);
    let period = Duration::from_millis(plan["period_ms"].as_u64().context("refresh period")?);
    let offset = Duration::from_millis(
        plan["presentation_offset_ms"]
            .as_u64()
            .context("presentation offset")?,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let issuer = format!(
        "did:web:127.0.0.1%3A{}:issuer",
        listener.local_addr()?.port()
    );
    let old = IssuerKey::new(&issuer, "old")?;
    let new = IssuerKey::new(&issuer, "new")?;
    let origin = Arc::new(TimedOrigin {
        document: Mutex::new(old.document.clone()),
        arrivals: Mutex::new(Vec::new()),
    });
    let service = origin.clone();
    let server = tokio::spawn(async move { service.serve(listener).await });

    let signed_list = invoke(
        env!("CARGO_BIN_EXE_spruceid-status-list-generator"),
        &["--status-list-url", STATUS_URL, "--created", CREATED],
    )?;
    let local = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
    let list = AnyStatusMap::from_bytes(&signed_list, VC_MEDIA, &local)
        .await?
        .decode()?;
    let mut runs = Vec::new();
    for run in plan["runs"].as_array().context("expected run list")? {
        let mut windows = Vec::new();
        for (slot, label) in run["windows"]
            .as_array()
            .context("planned windows")?
            .iter()
            .enumerate()
        {
            let has_status = match label.as_str() {
                Some("status") => true,
                Some("no-status") => false,
                Some("empty") => {
                    windows.push(None);
                    continue;
                }
                _ => anyhow::bail!("unexpected window label"),
            };
            let challenge = format!("run{}-window{slot}", run["run"]);
            let presentation = old.presentation(&issuer, &challenge, has_status).await?;
            windows.push(Some((challenge, has_status, presentation)));
        }
        let workload = TimedWorkload {
            window,
            period,
            presentation_offset: offset,
            windows,
        };
        let phase = run["phase_ms"].as_u64().context("planned timer phase")?;
        let mut arms = Vec::new();
        for arm in run["order"].as_array().context("planned arm order")? {
            arms.push(
                workload
                    .run(
                        arm.as_str().context("policy label")?,
                        &issuer,
                        phase,
                        &list,
                        &origin,
                    )
                    .await?,
            );
        }
        runs.push(json!({"plan": run, "arms": arms}));
    }
    let key_removal = compare_removal(&issuer, &old, &new, &origin).await?;
    assert!(
        !server.is_finished(),
        "fixture server ended during verification"
    );
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    println!(
        "{}",
        json!({"result": "pass", "transport": "loopback HTTP", "runs": runs, "key_removal": key_removal})
    );
    Ok(())
}
