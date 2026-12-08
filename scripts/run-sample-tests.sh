#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 0 ]]; then
    printf 'Usage: %s (tests stable Issuer and Verifier images with their Compose samples)\n' "$0" >&2
    exit 2
fi

scripts_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace_dir=$(cd -- "$scripts_dir/../.." && pwd)

exec "$scripts_dir/test-sample-compose.sh" pair \
    "$workspace_dir/swiyu-issuer/sample.compose.yml" \
    "$workspace_dir/swiyu-verifier/sample.compose.yml"
