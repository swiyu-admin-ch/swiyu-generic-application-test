#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf 'Usage: %s <issuer-image-tag> <verifier-image-tag>\n' "$0" >&2
    exit 2
fi

tag_pattern='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'
if [[ ! $1 =~ $tag_pattern || ! $2 =~ $tag_pattern ]]; then
    printf 'Expected two Docker image tags, for example 5.1.1 and dev.\n' >&2
    exit 2
fi

scripts_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace_dir=$(cd -- "$scripts_dir/../.." && pwd)

exec "$scripts_dir/test-sample-compose.sh" pair \
    "$workspace_dir/swiyu-issuer/sample.compose.yml" \
    "$workspace_dir/swiyu-verifier/sample.compose.yml" \
    "ghcr.io/swiyu-admin-ch/swiyu-issuer:$1" \
    "ghcr.io/swiyu-admin-ch/swiyu-verifier:$2"
