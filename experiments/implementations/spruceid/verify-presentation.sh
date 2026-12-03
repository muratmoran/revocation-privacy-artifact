#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'usage: %s PRESENTATION_FIXTURE\n' "$0" >&2
  exit 64
fi
if [[ -z "${EXPECTED_CHALLENGE:-}" ]]; then
  printf 'EXPECTED_CHALLENGE is required\n' >&2
  exit 64
fi
if [[ -z "${EXPECTED_DOMAIN:-}" ]]; then
  printf 'EXPECTED_DOMAIN is required\n' >&2
  exit 64
fi
if [[ -z "${EXPECTED_CREATED:-}" ]]; then
  printf 'EXPECTED_CREATED is required\n' >&2
  exit 64
fi
if [[ -z "${EXPECTED_STATUS_LIST_URL:-}" ]]; then
  printf 'EXPECTED_STATUS_LIST_URL is required\n' >&2
  exit 64
fi
if [[ -z "${RUN_ID:-}" ]]; then
  printf 'RUN_ID is required\n' >&2
  exit 64
fi
if [[ -z "${CORRELATION_ID:-}" ]]; then
  printf 'CORRELATION_ID is required\n' >&2
  exit 64
fi

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/_common.sh"
if [[ ! -x "$SPRUCE_PRESENTATION_BINARY" ]]; then
  printf 'presentation adapter missing; run ./prepare.sh first\n' >&2
  exit 69
fi

args=(
  "--presentation=$1"
  "--expected-challenge=$EXPECTED_CHALLENGE"
  "--expected-domain=$EXPECTED_DOMAIN"
  "--expected-created=$EXPECTED_CREATED"
  "--expected-status-list-url=$EXPECTED_STATUS_LIST_URL"
  "--run-id=$RUN_ID"
  "--correlation-id=$CORRELATION_ID"
  "--label=${LABEL:-}"
)
if [[ -n "${TLS_CA_CERT:-}" ]]; then
  if [[ ! -f "$TLS_CA_CERT" ]]; then
    printf 'TLS_CA_CERT is not a file: %s\n' "$TLS_CA_CERT" >&2
    exit 66
  fi
  args+=("--tls-ca-cert=$TLS_CA_CERT")
fi
if [[ -n "${SCHEDULED_CACHE_FILE:-}" ]]; then
  if [[ ! -f "$SCHEDULED_CACHE_FILE" ]]; then
    printf 'SCHEDULED_CACHE_FILE is not a file: %s\n' "$SCHEDULED_CACHE_FILE" >&2
    exit 66
  fi
  args+=("--scheduled-cache-file=$SCHEDULED_CACHE_FILE")
fi
exec "$SPRUCE_PRESENTATION_BINARY" "${args[@]}"
