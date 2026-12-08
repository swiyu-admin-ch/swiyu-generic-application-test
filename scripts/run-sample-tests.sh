#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --live ]]; then
    export SAMPLE_LIVE_REGISTRIES=true
    shift
fi
if [[ $# -gt 2 ]]; then
    printf 'Usage: %s [--live] [issuer-image-tag] [verifier-image-tag]\n' "$0" >&2
    exit 2
fi
export ISSUER_IMAGE_TAG=${1:-${ISSUER_IMAGE_TAG:-stable}}
export VERIFIER_IMAGE_TAG=${2:-${VERIFIER_IMAGE_TAG:-stable}}

scripts_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace_dir=$(cd -- "$scripts_dir/../.." && pwd)

exec "$scripts_dir/test-sample-compose.sh" pair \
    "$workspace_dir/swiyu-issuer/sample.compose.yml" \
    "$workspace_dir/swiyu-verifier/sample.compose.yml"
