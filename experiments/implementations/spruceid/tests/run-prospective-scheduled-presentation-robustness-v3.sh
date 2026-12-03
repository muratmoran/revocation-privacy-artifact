#!/usr/bin/env bash
set -euo pipefail

adapter=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
base_shell="$adapter/tests/run-signed-scheduled-presentation-robustness.sh"
base_wrapper="$adapter/tests/run-signed-scheduled-presentation-robustness.py"
prospective_wrapper="$adapter/tests/run-prospective-scheduled-presentation-robustness-v3.py"
real_python3=$(command -v python3)

python3() {
  if [[ $# -gt 0 && "$1" == "$base_wrapper" ]]; then
    command "$real_python3" "$prospective_wrapper" "${@:2}"
  else
    command "$real_python3" "$@"
  fi
}

source "$base_shell"
