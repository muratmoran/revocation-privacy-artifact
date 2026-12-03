#!/usr/bin/env bash
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
project=$(CDPATH= cd -- "$root/../../.." && pwd)
commit=39b5ea6da7fad0c36b3724e04eaa40009c9b7492
source_base=${PROCIVIS_SOURCE_DIR:-/private/tmp/proverif-vc-procivis}
target_dir=${PROCIVIS_TARGET_DIR:-/private/tmp/vcu-procivis-tls-equivalence-target}
cargo_bin=${PROCIVIS_CARGO:-$(command -v cargo || true)}
spruce_target=${SPRUCE_TARGET_DIR:-/private/tmp/vcu-spruce-tls-equivalence/target}
plan=${PROCIVIS_ROBUSTNESS_PLAN:?PROCIVIS_ROBUSTNESS_PLAN is required}
output_dir=${PROCIVIS_ROBUSTNESS_OUTPUT_DIR:?PROCIVIS_ROBUSTNESS_OUTPUT_DIR is required}
proxy_port=${PROCIVIS_ROBUSTNESS_PROXY_PORT:-39511}
backend_port=${PROCIVIS_ROBUSTNESS_BACKEND_PORT:-39512}
mirror_port=${PROCIVIS_ROBUSTNESS_MIRROR_PORT:-39513}
interface=${PROCIVIS_ROBUSTNESS_PCAP_INTERFACE:-lo0}
proxy_seed=${PROCIVIS_ROBUSTNESS_PROXY_SEED:-procivis-presentation-robustness-1}
upstream_url=https://127.0.0.1:$proxy_port/source/1
cover_url=https://127.0.0.1:$proxy_port/healthz
mirror_url=http://127.0.0.1:$mirror_port/status/1
overlay=$root/source-overlay/apps/core-server/tests/procivis_presentation_control.rs
integration_patch=$root/source-overlay/integration-tests.patch
scheduled_patch=$root/source-overlay/scheduled-cache-interval.patch
work=$(mktemp -d "${TMPDIR:-/tmp}/procivis-presentation-robustness.XXXXXX")
origin_pid=
proxy_pid=
mirror_pid=
pcap_pid=
lifecycle_pid=
scheduler_pid=
cover_pid=

cleanup() {
  for pid in "$cover_pid" "$scheduler_pid" "$lifecycle_pid" "$mirror_pid" "$proxy_pid" "$origin_pid"; do
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
  if [[ -n "$pcap_pid" ]]; then kill -INT "$pcap_pid" 2>/dev/null || true; wait "$pcap_pid" 2>/dev/null || true; fi
  if [[ "${PROCIVIS_ROBUSTNESS_KEEP_WORK:-0}" == 1 ]]; then
    printf 'retained Procivis presentation-robustness work directory: %s\n' "$work" >&2
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT INT TERM

for command in git openssl python3 tcpdump; do
  command -v "$command" >/dev/null 2>&1 || { printf 'missing dependency: %s\n' "$command" >&2; exit 127; }
done
[[ -n "$cargo_bin" && -x "$cargo_bin" ]] || { printf '%s\n' 'Rust cargo is required' >&2; exit 127; }
[[ -d "$source_base/.git" && $(git -C "$source_base" rev-parse HEAD) == "$commit" ]] || {
  printf '%s\n' 'pinned Procivis source checkout is unavailable or mismatched' >&2; exit 66;
}
[[ -f "$plan" ]] || { printf 'signed plan not found: %s\n' "$plan" >&2; exit 66; }
python3 "$project/experiments/common/check_pilot_run.py" --manifest "$plan" >/dev/null
run_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["run_id"])' "$plan")
if [[ -e "$output_dir" ]] && [[ -n "$(find "$output_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  printf 'refusing to overwrite non-empty evidence directory: %s\n' "$output_dir" >&2; exit 73
fi
mkdir -p "$output_dir" "$work/lists" "$work/mirror"

git clone --quiet --shared --no-checkout "$source_base" "$work/source"
git -C "$work/source" checkout --quiet --detach "$commit"
git -C "$work/source" apply "$integration_patch"
cp "$overlay" "$work/source/apps/core-server/tests/procivis_presentation_control.rs"
git -C "$work/source" apply "$scheduled_patch"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -subj /CN=vc-unlinkability-procivis-robustness-root \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$work/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes \
  -subj /CN=127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
  -addext keyUsage=critical,digitalSignature,keyEncipherment \
  -addext extendedKeyUsage=serverAuth -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$work/leaf.key" -out "$work/leaf.csr" >/dev/null 2>&1
openssl x509 -req -days 2 -copy_extensions copy \
  -in "$work/leaf.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
  -CAcreateserial -out "$work/leaf.crt" >/dev/null 2>&1

python3 "$project/experiments/fixtures/generate_common_status_corpus.py" \
  --output "$work/corpus" --status-url "$mirror_url" \
  --seed-hex 8bb351e292af85b8bbcf5be2a4afb39b7a1e758f0cc4fe9f34eab2ec00ad7631 \
  --credential-count 6 --revoked-count 4 --reissued-count 4 \
  --spruce-target-dir "$spruce_target" >/dev/null
python3 "$project/experiments/fixtures/check_common_status_corpus.py" "$work/corpus" \
  --expected-credentials 6 --expected-revoked 4 --expected-reissued 4 \
  >"$work/corpus-audit.json"
cp "$work/corpus/status-lists/legacy-vc-claim-jwt/issued.jwt" "$work/lists/valid.jwt"
cp "$work/corpus/status-lists/legacy-vc-claim-jwt/revoked.jwt" "$work/lists/revoked.jwt"
cp "$work/corpus/status-lists/legacy-vc-claim-jwt/reissued.jwt" "$work/lists/reissued.jwt"
cp "$work/lists/valid.jwt" "$work/upstream-active.jwt"

tool_bin=$(CDPATH= cd -- "$(dirname -- "$cargo_bin")" && pwd)
(
  cd "$work/source"
  PATH="$tool_bin:$PATH" CARGO_TARGET_DIR="$target_dir" \
  CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  "$cargo_bin" test --locked -j "${PROCIVIS_BUILD_JOBS:-4}" \
    -p core-server --test integration_tests --no-run >"$work/build.log" 2>&1
) || { tail -n 200 "$work/build.log" >&2; exit 1; }

python3 "$project/experiments/common/status_origin.py" \
  --credential "$work/upstream-active.jwt" --content-type application/jwt \
  --log "$work/upstream-origin.jsonl" --host 127.0.0.1 --port "$backend_port" \
  --status-path /source/1 --cache-control no-store --ready-file "$work/origin-ready.json" \
  --tls-cert "$work/leaf.crt" --tls-key "$work/leaf.key" \
  >"$work/origin.stdout" 2>"$work/origin.stderr" &
origin_pid=$!
for _ in $(seq 1 120); do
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
for _ in $(seq 1 120); do
  [[ -f "$work/proxy-ready.json" ]] && break
  kill -0 "$proxy_pid" 2>/dev/null || { printf '%s\n' 'transparent proxy exited' >&2; exit 70; }
  sleep 0.1
done
[[ -f "$work/proxy-ready.json" ]] || { printf '%s\n' 'transparent proxy not ready' >&2; exit 70; }

tcpdump -i "$interface" -U -w "$output_dir/procivis-presentation-robustness.pcap" "tcp port $proxy_port" \
  >"$output_dir/tcpdump.stdout" 2>"$output_dir/tcpdump.stderr" &
pcap_pid=$!
sleep 0.3
kill -0 "$pcap_pid" 2>/dev/null || { printf '%s\n' 'tcpdump did not start' >&2; exit 70; }

start_epoch=$(python3 -c 'import time; print(f"{time.time()+8.0:.6f}")')
printf '%s\n' "$start_epoch" >"$output_dir/start-epoch.txt"
python3 "$project/experiments/common/run_lifecycle_controller.py" \
  --lifecycle "$(dirname "$plan")/lifecycle.jsonl" --lists-dir "$work/lists" \
  --list-suffix jwt --active-list "$work/upstream-active.jwt" --start-epoch "$start_epoch" \
  --log "$output_dir/lifecycle-controller.jsonl" &
lifecycle_pid=$!
python3 "$project/experiments/common/run_scheduled_retriever_application_jwt.py" \
  --scheduler "$(dirname "$plan")/scheduler.jsonl" --status-url "$upstream_url" \
  --tls-ca "$work/ca.crt" --cache-file "$work/mirror/active.jwt" \
  --start-epoch "$start_epoch" --log "$output_dir/scheduler.jsonl" &
scheduler_pid=$!
python3 "$project/experiments/common/run_scheduled_cover.py" \
  --scheduler "$(dirname "$plan")/scheduler.jsonl" --cover-url "$cover_url" \
  --tls-ca "$work/ca.crt" --start-epoch "$start_epoch" --offset-seconds 2.5 \
  --log "$output_dir/cover.jsonl" &
cover_pid=$!
for _ in $(seq 1 160); do
  [[ -s "$work/mirror/active.jwt" ]] && break
  kill -0 "$scheduler_pid" 2>/dev/null || { printf '%s\n' 'scheduled retriever exited before bootstrap' >&2; exit 70; }
  sleep 0.05
done
[[ -s "$work/mirror/active.jwt" ]] || { printf '%s\n' 'scheduled bootstrap unavailable' >&2; exit 70; }

python3 "$project/experiments/common/status_origin.py" \
  --credential "$work/mirror/active.jwt" --content-type application/jwt \
  --log "$work/mirror-origin.jsonl" --host 127.0.0.1 --port "$mirror_port" \
  --status-path /status/1 --cache-control no-store --ready-file "$work/mirror-ready.json" \
  >"$work/mirror.stdout" 2>"$work/mirror.stderr" &
mirror_pid=$!
for _ in $(seq 1 120); do
  [[ -f "$work/mirror-ready.json" ]] && break
  kill -0 "$mirror_pid" 2>/dev/null || { printf '%s\n' 'verifier mirror exited' >&2; exit 70; }
  sleep 0.1
done
[[ -f "$work/mirror-ready.json" ]] || { printf '%s\n' 'verifier mirror not ready' >&2; exit 70; }

set +e
(
  cd "$work/source"
  PATH="$tool_bin:$PATH" CARGO_TARGET_DIR="$target_dir" \
  CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  VC_SIGNED_CORPUS_DIR="$work/corpus" \
  VC_SIGNED_GROUND_TRUTH="$(dirname "$plan")/ground-truth.jsonl" \
  VC_SIGNED_RUN_ID="$run_id" VC_SIGNED_START_EPOCH="$start_epoch" \
  VC_SIGNED_CACHE_REFRESH_AFTER=0 \
  VC_COMMON_HOLDER_JWK="$project/experiments/implementations/spruceid/fixtures/test-secret-key.jwk" \
  "$cargo_bin" test --locked -j "${PROCIVIS_BUILD_JOBS:-4}" \
    -p core-server --test integration_tests \
    procivis_signed_randomized_native_cache_pilot -- --nocapture \
    >"$output_dir/native-test.log" 2>&1
)
test_status=$?
set -e
if [[ $test_status -ne 0 ]]; then tail -n 240 "$output_dir/native-test.log" >&2; exit "$test_status"; fi
wait "$scheduler_pid"; scheduler_pid=
wait "$cover_pid"; cover_pid=
wait "$lifecycle_pid"; lifecycle_pid=

sleep 1
cp "$work/upstream-origin.jsonl" "$output_dir/origin.jsonl"
kill -INT "$pcap_pid" 2>/dev/null || true
wait "$pcap_pid" 2>/dev/null || true
pcap_pid=
tcpdump -tt -nn -r "$output_dir/procivis-presentation-robustness.pcap" \
  >"$output_dir/packets.txt" 2>"$output_dir/pcap-read.stderr"
python3 "$root/tests/analyze-signed-scheduled-presentation-robustness.py" \
  --test-log "$output_dir/native-test.log" --plan-manifest "$plan" \
  --upstream-origin-log "$work/upstream-origin.jsonl" --mirror-origin-log "$work/mirror-origin.jsonl" \
  --origin-output "$output_dir/origin.jsonl" --mirror-output "$output_dir/mirror.jsonl" \
  --lifecycle-log "$output_dir/lifecycle-controller.jsonl" --scheduler-log "$output_dir/scheduler.jsonl" \
  --overlay "$overlay" --integration-patch "$integration_patch" --scheduled-patch "$scheduled_patch" \
  --runner "$0" --output "$output_dir/analysis.json"
python3 "$project/experiments/common/tcpdump_tls_view.py" \
  --transcript "$output_dir/packets.txt" --origin-port "$proxy_port" \
  --output "$output_dir/tls-view.jsonl"
python3 "$project/experiments/common/check_pilot_run.py" \
  --manifest "$plan" --origin "$output_dir/origin.jsonl" \
  --tls-view "$output_dir/tls-view.jsonl" --mode admit \
  >"$output_dir/admission-audit.json"
python3 "$project/experiments/common/finalize_scheduled_capture.py" \
  --implementation procivis --analysis "$output_dir/analysis.json" \
  --origin "$output_dir/origin.jsonl" --pcap "$output_dir/procivis-presentation-robustness.pcap" \
  --transcript "$output_dir/packets.txt" --tls-view "$output_dir/tls-view.jsonl" \
  --plan-manifest "$plan" --output "$output_dir/capture.json"
