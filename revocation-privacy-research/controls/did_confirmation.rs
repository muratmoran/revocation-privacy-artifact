//! Runs a frozen workload using the same isolated fixture and verifier as the pilot.

use super::*;
use std::io::{self, Write};

fn write_record(record: &Value) -> Result<()> {
    let mut output = io::stdout().lock();
    writeln!(output, "D5_EVIDENCE={record}")?;
    output.flush()?;
    Ok(())
}

#[tokio::test]
async fn run_frozen_did_workload() -> Result<()> {
    let plan_path = std::env::var_os("D5_WORKLOAD_PATH").context("D5_WORKLOAD_PATH is required")?;
    let plan: Value = serde_json::from_slice(&fs::read(plan_path)?)?;
    let runs = plan["runs"].as_array().context("expected run list")?;
    let get_duration = |field: &str| -> Result<Duration> {
        Ok(Duration::from_millis(
            plan[field].as_u64().with_context(|| field.to_string())?,
        ))
    };
    let window = get_duration("window_ms")?;
    let period = get_duration("period_ms")?;
    let offset = get_duration("presentation_offset_ms")?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let issuer = format!(
        "did:web:127.0.0.1%3A{}:issuer",
        listener.local_addr()?.port()
    );
    let key = IssuerKey::new(&issuer, "issuer-key")?;
    let origin = Arc::new(TimedOrigin {
        document: Mutex::new(key.document.clone()),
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
    write_record(
        &json!({"type": "start", "study": plan["study"], "seed": plan["seed"], "planned_runs": runs.len()}),
    )?;

    for run in runs {
        let labels = run["windows"].as_array().context("window labels")?;
        let mut windows = Vec::with_capacity(labels.len());
        for (slot, label) in labels.iter().enumerate() {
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
            let bytes = key.presentation(&issuer, &challenge, has_status).await?;
            windows.push(Some((challenge, has_status, bytes)));
        }
        let workload = TimedWorkload {
            window,
            period,
            presentation_offset: offset,
            windows,
        };
        let phase = run["phase_ms"].as_u64().context("timer phase")?;
        for label in run["order"].as_array().context("arm order")? {
            let label = label.as_str().context("policy label")?;
            write_record(&json!({"type": "arm_start", "run": run["run"], "policy": label}))?;
            let arm = timeout(
                Duration::from_secs(20),
                workload.run(label, &issuer, phase, &list, &origin),
            )
            .await
            .with_context(|| format!("timeout in run {} {label}", run["run"]))?
            .with_context(|| format!("failed run {} {label}", run["run"]))?;
            write_record(&json!({"type": "arm_complete", "run": run["run"], "arm": arm}))?;
        }
    }
    assert!(
        !server.is_finished(),
        "fixture server ended during verification"
    );
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    write_record(&json!({"type": "complete", "runs": runs.len()}))?;
    Ok(())
}
