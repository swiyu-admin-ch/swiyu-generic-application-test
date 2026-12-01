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

run_sample() {
    local component=$1
    local image_tag=$2

    "$scripts_dir/test-sample-compose.sh" "$component" \
        "$workspace_dir/swiyu-$component/sample.compose.yml" \
        --image "ghcr.io/swiyu-admin-ch/swiyu-$component:$image_tag"
}

trap 'exit 130' INT
trap 'exit 143' TERM

status=0
run_sample issuer "$1" || status=$?
run_sample verifier "$2" || status=$?
exit "$status"
