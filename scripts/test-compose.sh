#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
project="swiyu-compose-test-$$-${RANDOM}"
compose=(docker compose --project-name "$project" --file "$repo_root/compose.yaml")

# Let Docker allocate host ports so local services and concurrent runs can coexist.
export POSTGRES_PORT=0 MOCKSERVER_PORT=0 ISSUER_PORT=0 VERIFIER_PORT=0

cleanup() {
    local status=$?
    if (( status != 0 )); then
        "${compose[@]}" ps --all >&2 || true
        "${compose[@]}" logs --no-color --tail 100 >&2 || true
    fi
    "${compose[@]}" down --volumes || exit 1
    exit "$status"
}

health_is_up() {
    local url=$1
    local status
    status=$(curl --noproxy '*' --silent --max-time 3 --output /dev/null --write-out '%{http_code}' "$url") &&
        [[ "$status" == 200 ]]
}

"${compose[@]}" config --quiet
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${compose[@]}" up --wait --wait-timeout 120

issuer_address=$("${compose[@]}" port swiyu-issuer-service 8080)
verifier_address=$("${compose[@]}" port verifier-service 8080)
issuer_health="http://$issuer_address/actuator/health"
verifier_health="http://$verifier_address/actuator/health"

deadline=$((SECONDS + 120))
until health_is_up "$issuer_health" && health_is_up "$verifier_health"; do
    if (( SECONDS >= deadline )); then
        printf 'Timed out waiting for HTTP 200 from the Issuer (%s) and Verifier (%s).\n' \
            "$issuer_health" "$verifier_health" >&2
        exit 1
    fi
    sleep 2
done

echo 'Compose startup passed. PostgreSQL and MockServer are healthy, and the Issuer and Verifier respond.'
