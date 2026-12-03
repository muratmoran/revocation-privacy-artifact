#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'usage: %s COMMON_SIGNED_CREDENTIAL\n' "$0" >&2
  exit 64
fi
for variable in RUN_ID CORRELATION_ID EXPECTED_DOMAIN EXPECTED_STATUS_LIST_URL; do
  if [[ -z "${!variable:-}" ]]; then
    printf '%s is required\n' "$variable" >&2
    exit 64
  fi
done

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/_common.sh"
if [[ ! -x "$SPRUCE_PRESENTATION_GENERATOR" || ! -x "$SPRUCE_PRESENTATION_BINARY" ]]; then
  printf 'presentation binaries missing; run ./prepare.sh first\n' >&2
  exit 69
fi
command -v python3 >/dev/null || {
  printf 'python3 is required\n' >&2
  exit 69
}

# Both values are generated immediately before signing. They are passed to the
# signer and verifier independently; the verifier does not derive its expected
# challenge from the untrusted presentation.
challenge=$(python3 "$here/support/fresh_run_value.py" challenge)
created=$(python3 "$here/support/fresh_run_value.py" created)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/spruceid-common-presentation.XXXXXX")
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

"$SPRUCE_PRESENTATION_GENERATOR" \
  --credential="$1" \
  --challenge="$challenge" \
  --domain="$EXPECTED_DOMAIN" \
  --created="$created" \
  >"$tmp/presentation.jsonld"

run_verifier() {
  EXPECTED_CHALLENGE=$challenge \
  EXPECTED_DOMAIN=$EXPECTED_DOMAIN \
  EXPECTED_CREATED=$created \
  EXPECTED_STATUS_LIST_URL=$EXPECTED_STATUS_LIST_URL \
  RUN_ID=$RUN_ID \
  CORRELATION_ID=$CORRELATION_ID \
  LABEL=${LABEL:-common-pilot} \
    "$here/verify-presentation.sh" "$tmp/presentation.jsonld"
}

if [[ -n "${EVIDENCE_OUT:-}" ]]; then
  run_verifier | tee "$EVIDENCE_OUT"
else
  run_verifier
fi
