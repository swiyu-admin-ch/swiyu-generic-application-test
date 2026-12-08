#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077

usage() {
    printf 'Usage: %s [--trusted] [--live] [--env-file <private-file>] [issuer-image-tag] [verifier-image-tag]\n' "$0" >&2
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --env-file)
            [[ $# -ge 2 && -f $2 ]] || usage
            export SAMPLE_REGISTRY_ENV="$2" SAMPLE_LIVE_REGISTRIES=true
            shift 2 ;;
        --live) export SAMPLE_LIVE_REGISTRIES=true; shift ;;
        --trusted) export SAMPLE_LIVE_REGISTRIES=true SAMPLE_TRUSTED_REGISTRIES=true; shift ;;
        --*) usage ;;
        *) break ;;
    esac
done
[[ $# -le 2 ]] || usage
export ISSUER_IMAGE_TAG=${1:-${ISSUER_IMAGE_TAG:-stable}}
export VERIFIER_IMAGE_TAG=${2:-${VERIFIER_IMAGE_TAG:-stable}}
for tag in "$ISSUER_IMAGE_TAG" "$VERIFIER_IMAGE_TAG"; do
    [[ $tag =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || usage
done

scripts_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$scripts_dir/.." && pwd)
workspace_dir=$(cd -- "$repo_root/.." && pwd)
command -v python3 > /dev/null || { printf 'Python 3 is required to generate the local report.\n' >&2; exit 1; }
report_id=$(date -u +%Y%m%dT%H%M%SZ)-$$
report_dir="$repo_root/target/sample-reports/$report_id"
mkdir -p -- "$report_dir"
report_file="$report_dir/TEST-junit-jupiter.xml"
console_log=$(mktemp)
trap 'rm -f -- "$console_log"' EXIT
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
started_seconds=$SECONDS

set +e
"$scripts_dir/test-sample-compose.sh" pair \
    "$workspace_dir/swiyu-issuer/sample.compose.yml" \
    "$workspace_dir/swiyu-verifier/sample.compose.yml" 2>&1 | tee "$console_log"
status=${PIPESTATUS[0]}
set -e

report_status=0
python3 "$scripts_dir/sample-junit-report.py" \
    --console "$console_log" --output "$report_file" --started-at "$started_at" \
    --duration "$((SECONDS - started_seconds))" --exit-code "$status" \
    --issuer-tag "$ISSUER_IMAGE_TAG" --verifier-tag "$VERIFIER_IMAGE_TAG" \
    --mode "${SAMPLE_LIVE_REGISTRIES:-false}" --trusted "${SAMPLE_TRUSTED_REGISTRIES:-false}" || report_status=$?
if [[ -f "$report_file" ]]; then
    printf '[Xray JUnit report] %s\n' "$report_file"
fi
if (( status != 0 )); then exit "$status"; fi
exit "$report_status"
