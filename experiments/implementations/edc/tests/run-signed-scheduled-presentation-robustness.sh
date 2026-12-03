#!/usr/bin/env bash
set -euo pipefail

adapter=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
project=$(cd -- "$adapter/../../.." && pwd)
source "$adapter/_common.sh"
plan=${EDC_ROBUSTNESS_PLAN:?EDC_ROBUSTNESS_PLAN is required}
output_dir=${EDC_ROBUSTNESS_OUTPUT_DIR:?EDC_ROBUSTNESS_OUTPUT_DIR is required}
proxy_port=${EDC_ROBUSTNESS_PROXY_PORT:-39401}
backend_port=${EDC_ROBUSTNESS_BACKEND_PORT:-39402}
mirror_port=${EDC_ROBUSTNESS_MIRROR_PORT:-39403}
adapter_port=${EDC_ROBUSTNESS_ADAPTER_PORT:-18401}
interface=${EDC_ROBUSTNESS_PCAP_INTERFACE:-lo0}
proxy_seed=${EDC_ROBUSTNESS_PROXY_SEED:-edc-presentation-robustness-1}
upstream_url=https://127.0.0.1:$proxy_port/source/1
cover_url=https://127.0.0.1:$proxy_port/healthz
mirror_url=http://127.0.0.1:$mirror_port/status/1
work=$(mktemp -d "${TMPDIR:-/tmp}/edc-presentation-robustness.XXXXXX")
origin_pid=
proxy_pid=
mirror_pid=
pcap_pid=
scheduler_pid=
cover_pid=
lifecycle_pid=
adapter_pid=

cleanup() {
  for pid in "$cover_pid" "$scheduler_pid" "$lifecycle_pid" "$adapter_pid" "$mirror_pid" "$proxy_pid" "$origin_pid"; do
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
  if [[ -n "$pcap_pid" ]]; then kill -INT "$pcap_pid" 2>/dev/null || true; wait "$pcap_pid" 2>/dev/null || true; fi
  if [[ "${EDC_ROBUSTNESS_KEEP_WORK:-0}" == 1 ]]; then
    printf 'retained EDC presentation-robustness work directory: %s\n' "$work" >&2
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT INT TERM

for command in curl java openssl python3 tcpdump; do
  command -v "$command" >/dev/null 2>&1 || { printf 'missing dependency: %s\n' "$command" >&2; exit 127; }
done
[[ -f "$plan" ]] || { printf 'signed plan not found: %s\n' "$plan" >&2; exit 66; }
if [[ -e "$output_dir" ]] && [[ -n "$(find "$output_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  printf 'refusing to overwrite non-empty evidence directory: %s\n' "$output_dir" >&2
  exit 73
fi
mkdir -p "$output_dir" "$work/lists" "$work/mirror"
python3 "$project/experiments/common/check_pilot_run.py" --manifest "$plan" >/dev/null

if [[ "${EDC_ROBUSTNESS_SKIP_PREPARE:-0}" != 1 ]]; then
  "$adapter/prepare.sh" >/dev/null
fi
edc_assert_source_pin >/dev/null
edc_assert_runner_integrity || { printf '%s\n' 'EDC runner is not prepared' >&2; exit 70; }

openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -subj /CN=vc-unlinkability-edc-robustness-root \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$work/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes \
  -subj /CN=127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
  -addext keyUsage=critical,digitalSignature,keyEncipherment \
  -addext extendedKeyUsage=serverAuth -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$work/leaf.key" -out "$work/leaf.csr" >/dev/null 2>&1
openssl x509 -req -days 2 -copy_extensions copy \
  -in "$work/leaf.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
  -CAcreateserial -out "$work/leaf.crt" >/dev/null 2>&1

python3 "$adapter/tests/make-scheduled-fixtures.py" \
  --out "$work/lists" --mirror-url "$mirror_url" >"$work/fixture-summary.json"
cp "$work/lists/valid.jwt" "$work/upstream-active.jwt"

python3 "$project/experiments/common/status_origin.py" \
  --credential "$work/upstream-active.jwt" --content-type application/vc+jwt \
  --log "$work/upstream-origin.jsonl" --host 127.0.0.1 --port "$backend_port" \
  --status-path /source/1 --cache-control no-store --ready-file "$work/origin-ready.json" \
  --tls-cert "$work/leaf.crt" --tls-key "$work/leaf.key" \
  >"$work/origin.stdout" 2>"$work/origin.stderr" &
origin_pid=$!
for _ in {1..120}; do
  [[ -f "$work/origin-ready.json" ]] && break
  kill -0 "$origin_pid" 2>/dev/null || { printf '%s\n' 'issuer origin exited' >&2; exit 70; }
  sleep 0.1
done
[[ -f "$work/origin-ready.json" ]] || { printf '%s\n' 'issuer origin not ready' >&2; exit 70; }

python3 "$project/experiments/common/tcp_impairment_proxy.py" \
  --listen-host 127.0.0.1 --listen-port "$proxy_port" \
  --target-host 127.0.0.1 --target-port "$backend_port" \
  --latency-ms 25 --jitter-ms 20 --rate-bytes-per-second 200000 \
  --seed "$proxy_seed" --log "$output_dir/proxy.jsonl" --ready-file "$work/proxy-ready.json" \
  >"$work/proxy.stdout" 2>"$work/proxy.stderr" &
proxy_pid=$!
for _ in {1..120}; do
  [[ -f "$work/proxy-ready.json" ]] && break
  kill -0 "$proxy_pid" 2>/dev/null || { printf '%s\n' 'transparent proxy exited' >&2; exit 70; }
  sleep 0.1
done
[[ -f "$work/proxy-ready.json" ]] || { printf '%s\n' 'transparent proxy not ready' >&2; exit 70; }

tcpdump -i "$interface" -U -w "$output_dir/edc-presentation-robustness.pcap" "tcp port $proxy_port" \
  >"$output_dir/tcpdump.stdout" 2>"$output_dir/tcpdump.stderr" &
pcap_pid=$!
sleep 0.3
kill -0 "$pcap_pid" 2>/dev/null || { printf '%s\n' 'tcpdump did not start' >&2; exit 70; }

start_epoch=$(python3 -c 'import time; print(f"{time.time()+5.0:.6f}")')
printf '%s\n' "$start_epoch" >"$output_dir/start-epoch.txt"
python3 "$project/experiments/common/run_lifecycle_controller.py" \
  --lifecycle "$(dirname "$plan")/lifecycle.jsonl" --lists-dir "$work/lists" \
  --list-suffix jwt --active-list "$work/upstream-active.jwt" --start-epoch "$start_epoch" \
  --log "$output_dir/lifecycle-controller.jsonl" &
lifecycle_pid=$!
python3 "$project/experiments/common/run_scheduled_retriever_jwt.py" \
  --scheduler "$(dirname "$plan")/scheduler.jsonl" --status-url "$upstream_url" \
  --tls-ca "$work/ca.crt" --cache-file "$work/mirror/active.jwt" \
  --start-epoch "$start_epoch" --log "$output_dir/scheduler.jsonl" &
scheduler_pid=$!
python3 "$project/experiments/common/run_scheduled_cover.py" \
  --scheduler "$(dirname "$plan")/scheduler.jsonl" --cover-url "$cover_url" \
  --tls-ca "$work/ca.crt" --start-epoch "$start_epoch" --offset-seconds 2.5 \
  --log "$output_dir/cover.jsonl" &
cover_pid=$!
for _ in {1..160}; do
  [[ -s "$work/mirror/active.jwt" ]] && break
  kill -0 "$scheduler_pid" 2>/dev/null || { printf '%s\n' 'scheduled retriever exited before bootstrap' >&2; exit 70; }
  sleep 0.05
done
[[ -s "$work/mirror/active.jwt" ]] || { printf '%s\n' 'scheduled bootstrap unavailable' >&2; exit 70; }

python3 "$project/experiments/common/status_origin.py" \
  --credential "$work/mirror/active.jwt" --content-type application/vc+jwt \
  --log "$work/mirror-origin.jsonl" --host 127.0.0.1 --port "$mirror_port" \
  --status-path /status/1 --cache-control no-store --ready-file "$work/mirror-ready.json" \
  >"$work/mirror.stdout" 2>"$work/mirror.stderr" &
mirror_pid=$!
for _ in {1..120}; do
  [[ -f "$work/mirror-ready.json" ]] && break
  kill -0 "$mirror_pid" 2>/dev/null || { printf '%s\n' 'verifier mirror exited' >&2; exit 70; }
  sleep 0.1
done
[[ -f "$work/mirror-ready.json" ]] || { printf '%s\n' 'verifier mirror not ready' >&2; exit 70; }

export EDC_ADAPTER_HOST=127.0.0.1
export EDC_ADAPTER_PORT="$adapter_port"
export EDC_STATUS_PUBLIC_KEY_PEM="$work/lists/status-public-key.pem"
export EDC_STATUS_KEY_ID=did:example:vc-unlinkability-edc-status#key-1
export EDC_REVOCATION_CACHE_MS=1
"$EDC_RUNNER" >"$work/adapter.log" 2>&1 &
adapter_pid=$!
adapter_url=http://127.0.0.1:$adapter_port
for _ in {1..120}; do
  if curl --silent --fail --max-time 1 "$adapter_url/health" >/dev/null; then break; fi
  kill -0 "$adapter_pid" 2>/dev/null || { printf '%s\n' 'native EDC runner exited' >&2; exit 70; }
  sleep 0.1
done
curl --silent --fail --max-time 1 "$adapter_url/health" >/dev/null || { printf '%s\n' 'native EDC runner not ready' >&2; exit 70; }

python3 "$adapter/tests/run-signed-scheduled-presentation-robustness.py" \
  --plan-manifest "$plan" --adapter-dir "$adapter" --adapter-url "$adapter_url" \
  --private-key "$work/lists/status-private-key.pem" --public-key "$work/lists/status-public-key.pem" \
  --mirror-url "$mirror_url" --upstream-origin-log "$work/upstream-origin.jsonl" \
  --mirror-origin-log "$work/mirror-origin.jsonl" --start-epoch "$start_epoch" \
  --scheduler-log "$output_dir/scheduler.jsonl" --lifecycle-log "$output_dir/lifecycle-controller.jsonl" \
  --output "$output_dir/analysis.json" --origin-output "$output_dir/origin-presentation.jsonl" \
  --mirror-output "$output_dir/mirror.jsonl"

wait "$scheduler_pid"; scheduler_pid=
wait "$cover_pid"; cover_pid=
wait "$lifecycle_pid"; lifecycle_pid=
sleep 1
cp "$work/upstream-origin.jsonl" "$output_dir/origin.jsonl"
kill -INT "$pcap_pid" 2>/dev/null || true
wait "$pcap_pid" 2>/dev/null || true
pcap_pid=
tcpdump -tt -nn -r "$output_dir/edc-presentation-robustness.pcap" \
  >"$output_dir/packets.txt" 2>"$output_dir/pcap-read.stderr"
python3 "$project/experiments/common/tcpdump_tls_view.py" \
  --transcript "$output_dir/packets.txt" --origin-port "$proxy_port" \
  --output "$output_dir/tls-view.jsonl"
python3 "$project/experiments/common/check_pilot_run.py" \
  --manifest "$plan" --origin "$output_dir/origin.jsonl" \
  --tls-view "$output_dir/tls-view.jsonl" --mode admit \
  >"$output_dir/admission-audit.json"
python3 "$project/experiments/common/finalize_scheduled_capture.py" \
  --implementation edc --analysis "$output_dir/analysis.json" \
  --origin "$output_dir/origin.jsonl" --pcap "$output_dir/edc-presentation-robustness.pcap" \
  --transcript "$output_dir/packets.txt" --tls-view "$output_dir/tls-view.jsonl" \
  --plan-manifest "$plan" --output "$output_dir/capture.json"
