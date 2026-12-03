#!/usr/bin/env bash

set -euo pipefail
adapter_dir="$(cd "$(dirname "$0")/.." && pwd)"
common_origin="$adapter_dir/../../common/status_origin.py"
fixture_generator="${EDC_PILOT_FIXTURE_GENERATOR:-$adapter_dir/tests/make-fixtures.py}"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/vc-unlinkability-edc-pilot.XXXXXX")"
origin_pid=""
adapter_pid=""
proxy_pid=""

export EDC_ADAPTER_HOST="${EDC_ADAPTER_HOST:-127.0.0.1}"
export EDC_ADAPTER_PORT="${EDC_ADAPTER_PORT:-17005}"
export EDC_STATE_DIR="$work_dir/adapter-state"
origin_host="${EDC_PILOT_ORIGIN_HOST:-127.0.0.1}"
origin_port="${EDC_PILOT_ORIGIN_PORT:-18089}"
origin_backend_port="${EDC_PILOT_ORIGIN_BACKEND_PORT:-$origin_port}"
status_path="${EDC_PILOT_STATUS_PATH:-/status/1}"
cache_ms="${EDC_PILOT_CACHE_MS:-3000}"
origin_cache_control="${EDC_PILOT_ORIGIN_CACHE_CONTROL:-public, max-age=0, must-revalidate}"
trials="${EDC_PILOT_TRIALS:-12}"
seed="${EDC_PILOT_SEED:-edc-calibration-1}"
interval_ms="${EDC_PILOT_INTERVAL_MS:-500}"
settle_ms="${EDC_PILOT_SETTLE_MS:-75}"
noise_windows="${EDC_PILOT_NOISE_WINDOWS:-0}"
noise_seed="${EDC_PILOT_NOISE_SEED:-edc-noise-calibration-1}"
noise_offset_ms="${EDC_PILOT_NOISE_OFFSET_MS:-40}"
proxy_latency_ms="${EDC_PILOT_PROXY_LATENCY_MS:-0}"
proxy_jitter_ms="${EDC_PILOT_PROXY_JITTER_MS:-0}"
proxy_rate="${EDC_PILOT_PROXY_RATE_BYTES_PER_SECOND:-0}"
proxy_seed="${EDC_PILOT_PROXY_SEED:-edc-transparent-proxy-1}"
output="${EDC_PILOT_OUTPUT:-$adapter_dir/.state/randomized-pilot-$(date -u +%Y%m%dT%H%M%SZ).json}"
origin_output="${EDC_PILOT_ORIGIN_OUTPUT:-${output%.json}.origin.jsonl}"
pcap_output="${EDC_PILOT_PCAP_OUTPUT:-}"
pcap_interface="${EDC_PILOT_PCAP_INTERFACE:-lo0}"
pcap_pid=""
scheme=http
tls_args=()

cleanup() {
  if [[ -n "$adapter_pid" ]] && kill -0 "$adapter_pid" 2>/dev/null; then
    kill "$adapter_pid" 2>/dev/null || true
    wait "$adapter_pid" 2>/dev/null || true
  else
    "$adapter_dir/stop.sh" >/dev/null 2>&1 || true
  fi
  if [[ -n "$origin_pid" ]] && kill -0 "$origin_pid" 2>/dev/null; then
    kill "$origin_pid" 2>/dev/null || true
    wait "$origin_pid" 2>/dev/null || true
  fi
  if [[ -n "$proxy_pid" ]] && kill -0 "$proxy_pid" 2>/dev/null; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
  fi
  if [[ -n "$pcap_pid" ]] && kill -0 "$pcap_pid" 2>/dev/null; then
    kill -INT "$pcap_pid" 2>/dev/null || true
    wait "$pcap_pid" 2>/dev/null || true
  fi
  rm -rf "$work_dir"
}
trap cleanup EXIT INT TERM

if [[ "$status_path" != /* ]]; then
  echo "EDC_PILOT_STATUS_PATH must begin with /" >&2
  exit 2
fi
if [[ -n "${EDC_PILOT_TLS_CERT:-}${EDC_PILOT_TLS_KEY:-}" ]]; then
  if [[ -z "${EDC_PILOT_TLS_CERT:-}" || -z "${EDC_PILOT_TLS_KEY:-}" ]]; then
    echo "EDC_PILOT_TLS_CERT and EDC_PILOT_TLS_KEY must be supplied together" >&2
    exit 2
  fi
  scheme=https
  tls_args+=(--tls-cert "$EDC_PILOT_TLS_CERT" --tls-key "$EDC_PILOT_TLS_KEY")
  tls_ca="${EDC_PILOT_TLS_CA:-$EDC_PILOT_TLS_CERT}"
  [[ -f "$tls_ca" ]] || { echo "EDC_PILOT_TLS_CA is not a file" >&2; exit 2; }
  command -v keytool >/dev/null || { echo "keytool is required for the EDC TLS trust store" >&2; exit 69; }
  keytool -importcert -noprompt -storetype PKCS12 \
    -keystore "$work_dir/edc-pilot-truststore.p12" -storepass changeit \
    -alias vc-pilot-origin -file "$tls_ca" >/dev/null 2>&1
  export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Djavax.net.ssl.trustStore=$work_dir/edc-pilot-truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=PKCS12"
fi
status_url="$scheme://$origin_host:$origin_port$status_path"

for command in curl openssl python3; do
  command -v "$command" >/dev/null || { echo "$command is required" >&2; exit 69; }
done

if [[ "${EDC_PILOT_SKIP_PREPARE:-0}" != 1 ]]; then
  "$adapter_dir/prepare.sh" >/dev/null
fi
[[ -f "$fixture_generator" ]] || { echo "EDC fixture generator is not a file: $fixture_generator" >&2; exit 66; }
python3 "$fixture_generator" --out "$work_dir" --status-url "$status_url" >/dev/null
export EDC_STATUS_PUBLIC_KEY_PEM="$work_dir/status-public-key.pem"
export EDC_STATUS_KEY_ID="did:example:vc-unlinkability-edc-status#key-1"
export EDC_REVOCATION_CACHE_MS="$cache_ms"

cp "$work_dir/valid.jwt" "$work_dir/active.jwt"
origin_args=(
  "$common_origin"
  --credential "$work_dir/active.jwt"
  --log "$work_dir/origin.jsonl"
  --host "$origin_host"
  --port "$origin_backend_port"
  --status-path "$status_path"
  --content-type application/vc+jwt
  --cache-control "$origin_cache_control"
  --ready-file "$work_dir/origin.ready.json"
)
if [[ ${#tls_args[@]} -gt 0 ]]; then
  origin_args+=("${tls_args[@]}")
fi
python3 "${origin_args[@]}" >"$work_dir/origin.log" 2>&1 &
origin_pid=$!

for _ in $(seq 1 120); do
  health_args=(--silent --fail --max-time 1)
  if [[ "$scheme" == https ]]; then
    health_args+=(--cacert "$tls_ca")
  fi
  if [[ -f "$work_dir/origin.ready.json" ]] && \
      curl "${health_args[@]}" "$scheme://$origin_host:$origin_backend_port/healthz" >/dev/null; then
    break
  fi
  kill -0 "$origin_pid" 2>/dev/null || { echo "controlled origin exited" >&2; exit 70; }
  sleep 0.1
done
[[ -f "$work_dir/origin.ready.json" ]] || { echo "controlled origin not ready" >&2; exit 70; }

transport_profile=direct-localhost
if [[ "$origin_backend_port" != "$origin_port" ]]; then
  [[ "$scheme" == https ]] || { echo "transparent impairment proxy requires TLS" >&2; exit 2; }
  transport_profile=transparent-tcp-proxy
  python3 "$adapter_dir/../../common/tcp_impairment_proxy.py" \
    --listen-host "$origin_host" --listen-port "$origin_port" \
    --target-host "$origin_host" --target-port "$origin_backend_port" \
    --latency-ms "$proxy_latency_ms" --jitter-ms "$proxy_jitter_ms" \
    --rate-bytes-per-second "$proxy_rate" --seed "$proxy_seed" \
    --log "$work_dir/proxy.jsonl" --ready-file "$work_dir/proxy.ready.json" \
    >"$work_dir/proxy.stdout" 2>"$work_dir/proxy.stderr" &
  proxy_pid=$!
  for _ in $(seq 1 120); do
    [[ -f "$work_dir/proxy.ready.json" ]] && break
    kill -0 "$proxy_pid" 2>/dev/null || { echo "transparent impairment proxy exited" >&2; exit 70; }
    sleep 0.1
  done
  [[ -f "$work_dir/proxy.ready.json" ]] || { echo "transparent impairment proxy not ready" >&2; exit 70; }
fi

adapter_url="http://$EDC_ADAPTER_HOST:$EDC_ADAPTER_PORT"
if [[ -n "${EDC_PILOT_RUNNER_BIN:-}" ]]; then
  [[ -x "$EDC_PILOT_RUNNER_BIN" ]] || { echo "EDC_PILOT_RUNNER_BIN is not executable" >&2; exit 66; }
  "$EDC_PILOT_RUNNER_BIN" >"$work_dir/adapter.log" 2>&1 &
  adapter_pid=$!
  for _ in $(seq 1 120); do
    if curl --silent --fail --max-time 1 "$adapter_url/health" >/dev/null; then
      break
    fi
    kill -0 "$adapter_pid" 2>/dev/null || { echo "native EDC runner exited" >&2; exit 70; }
    sleep 0.1
  done
  curl --silent --fail --max-time 1 "$adapter_url/health" >/dev/null || { echo "native EDC runner not ready" >&2; exit 70; }
else
  "$adapter_dir/start.sh" >/dev/null
fi
pilot_args=(
  "$adapter_dir/tests/run-randomized-pilot.py"
  --adapter-dir "$adapter_dir"
  --private-key "$work_dir/status-private-key.pem"
  --public-key "$work_dir/status-public-key.pem"
  --origin-log "$work_dir/origin.jsonl"
  --status-url "$status_url"
  --output "$output"
  --origin-output "$origin_output"
  --trials "$trials"
  --seed "$seed"
  --interval-ms "$interval_ms"
  --settle-ms "$settle_ms"
  --cache-ms "$cache_ms"
  --origin-cache-control "$origin_cache_control"
  --transport-profile "$transport_profile"
  --transport-latency-ms "$proxy_latency_ms"
  --transport-jitter-ms "$proxy_jitter_ms"
  --transport-rate-bytes-per-second "$proxy_rate"
  --transport-seed "$proxy_seed"
)
if [[ -n "$adapter_pid" ]]; then
  pilot_args+=(--adapter-url "$adapter_url")
fi
if [[ "$noise_windows" != 0 ]]; then
  [[ "$scheme" == https ]] || { echo "EDC_PILOT_NOISE_WINDOWS requires the TLS origin" >&2; exit 2; }
  pilot_args+=(
    --noise-url "$scheme://$origin_host:$origin_port/healthz"
    --noise-tls-ca "$tls_ca"
    --noise-windows "$noise_windows"
    --noise-seed "$noise_seed"
    --noise-offset-ms "$noise_offset_ms"
  )
fi
if [[ -n "$pcap_output" ]]; then
  [[ "$scheme" == https ]] || { echo "EDC_PILOT_PCAP_OUTPUT requires the TLS origin" >&2; exit 2; }
  command -v tcpdump >/dev/null || { echo "tcpdump is required for passive capture" >&2; exit 69; }
  mkdir -p "$(dirname "$pcap_output")"
  tcpdump -i "$pcap_interface" -U -w "$pcap_output" "tcp port $origin_port" \
    >"${pcap_output}.tcpdump.stdout" 2>"${pcap_output}.tcpdump.stderr" &
  pcap_pid=$!
  sleep 0.25
  kill -0 "$pcap_pid" 2>/dev/null || { echo "tcpdump did not start" >&2; exit 70; }
  pilot_args+=(--passive-tls-capture)
fi
python3 "${pilot_args[@]}"

if [[ -n "$pcap_pid" ]]; then
  # macOS BPF delivery can lag the last localhost exchange; allow tcpdump to
  # drain its kernel buffer before requesting a clean shutdown.
  sleep 1
  kill -INT "$pcap_pid" 2>/dev/null || true
  wait "$pcap_pid" 2>/dev/null || true
  pcap_pid=""
  tcpdump -tt -nn -r "$pcap_output" >"${pcap_output%.pcap}.packets.txt" 2>"${pcap_output}.read.stderr"
  python3 - "$output" "$origin_output" "$pcap_output" "${pcap_output%.pcap}.packets.txt" "${pcap_output%.pcap}.capture.json" <<'PY'
import datetime, hashlib, json, pathlib, sys
analysis, origin, pcap, transcript, destination = map(pathlib.Path, sys.argv[1:])
def artifact(path):
    return {"path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size}
packet_count = sum(1 for line in transcript.read_text().splitlines() if line.strip())
if pcap.stat().st_size <= 24 or packet_count == 0:
    raise SystemExit("passive TLS capture contains no packets")
record = {
    "schema": "vc-unlinkability.edc-tls-capture-calibration/v1",
    "classification": "passive-tls-packet-capture-calibration-not-privacy-result",
    "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "analysis": artifact(analysis),
    "origin_view": artifact(origin),
    "pcap": artifact(pcap),
    "packet_transcript": artifact(transcript),
    "captured_packet_count": packet_count,
    "payload_decryption_performed": False,
    "traffic_classifier_run": False,
    "claim_boundary": "Synthetic localhost EDC calibration capture only; not a TLS inference, full DCP, production-network, or privacy result.",
}
destination.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
print(json.dumps(record, indent=2, sort_keys=True))
PY
fi
