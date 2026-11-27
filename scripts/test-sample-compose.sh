#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 && $# != 4 ]] || [[ $# == 4 && ( $3 != --image || -z $4 ) ]]; then
    echo "Usage: $0 <issuer|verifier> <sample.compose.yml> [--image <reference>]" >&2
    exit 2
fi

component=$1
case "$component" in
    issuer)
        service=swiyu-issuer-service
        database=postgres
        fixture_variables=(ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD STATUS_LIST_KEY
            DID_SDJWT_VERIFICATION_METHOD SDJWT_KEY SWIYU_PARTNER_ID SWIYU_STATUS_REGISTRY_CUSTOMER_KEY
            SWIYU_STATUS_REGISTRY_CUSTOMER_SECRET SWIYU_STATUS_REGISTRY_BOOTSTRAP_REFRESH_TOKEN
            SWIYU_STATUS_REGISTRY_TOKEN_URL SWIYU_STATUS_REGISTRY_API_URL)
        ;;
    verifier)
        service=verifier-service
        database=verifier_postgres
        fixture_variables=(VERIFIER_DID DID_VERIFICATION_METHOD SIGNING_KEY)
        ;;
    *) echo "Unknown component: $component" >&2; exit 2 ;;
esac

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
phase=preflight
compose_started=false

fail() {
    printf 'FAIL [%s/%s] %s\n' "$component" "$phase" "$*" >&2
    exit 1
}

for command in docker curl jq git; do
    command -v "$command" > /dev/null || fail "Required command is missing: $command"
done
[[ -f $2 ]] || fail "Sample file not found: $2"
sample=$(cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
image_override=${4:-}
project="swiyu-sample-$component-$$-$RANDOM"
work_dir=$(mktemp -d)
override="$work_dir/override.yaml"
body="$work_dir/response.json"
compose=(docker compose --env-file /dev/null --project-name "$project" --file "$sample" --file "$override")

cleanup() {
    local status=$?
    if (( status != 0 )); then
        printf 'Failed phase: %s/%s (exit %s)\n' "$component" "$phase" "$status" >&2
        if "$compose_started"; then
            "${compose[@]}" ps --all >&2 || true
            "${compose[@]}" logs --no-color --tail 250 2>&1 | awk '
                {
                    gsub(sprintf("%c", 27) "\\[[0-9;]*m", "")
                    line = tolower($0)
                    if (line ~ /-----begin .*private key-----/) private_key = 1
                    sensitive = line ~ /authorization|password|secret|private.key|signing.key|sdjwt.key|status.list.key/
                    token_value = line ~ /bearer[[:space:]]|local-[a-z]+-token|(access|refresh|id)[ _-]?token["[:space:]]*[:=]/
                    payload = line ~ /request body|response body|deeplink|(swiyu(-verify)?|openid-credential-offer|openid4vp):\/\/|eyj[a-z0-9_-]+\.[a-z0-9_-]+\./
                    stack_frame = line ~ /\|[[:space:]]+at [a-z_$]|common frames omitted/
                    if (!private_key && !sensitive && !token_value && !payload && !stack_frame) print
                    if (line ~ /-----end .*private key-----/) private_key = 0
                }
            ' >&2 || true
        fi
    fi
    if "$compose_started" && ! "${compose[@]}" down --volumes; then
        printf 'FAIL [%s/cleanup] Docker Compose could not remove project %s\n' "$component" "$project" >&2
        status=1
    fi
    rm -rf -- "$work_dir"
    if (( status == 0 )); then
        printf 'PASS [%s] %s\n' "$component" "$outcome"
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Read only fixtures for the component under test. The checked-in sample .env files contain user placeholders.
fixtures=$(
    unset ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD DID_SDJWT_VERIFICATION_METHOD
    unset VERIFIER_DID DID_VERIFICATION_METHOD
    docker compose --env-file /dev/null --file "$repo_root/compose.yaml" config --format json
)
for name in "${fixture_variables[@]}"; do
    value=$(jq -er --arg service "$service" --arg name "$name" \
        '.services[$service].environment[$name] | strings | select(length > 0)' <<< "$fixtures") ||
        fail "Missing test fixture: $name"
    export "$name=$value"
done
export EXTERNAL_URL="https://$component.example.test"
export SPRING_APPLICATION_NAME="swiyu-sample-$component"
export SWIYU_STATUS_REGISTRY_ACCESS_TOKEN=local-sample-token

cat > "$override" <<EOF
services:
  $database:
    ports: !reset []
  $service:
    platform: linux/amd64
    ports: !override
      - "127.0.0.1::8080"
EOF
if [[ -n $image_override ]]; then
    printf '    image: %s\n' "$(jq -n --arg image "$image_override" '$image')" >> "$override"
fi
if [[ $component == issuer ]]; then
    mock_image=$(jq -er '.services.mockServer.image' <<< "$fixtures")
    mock_config=$(jq -n --arg path "$repo_root/init.json" '$path')
    cat >> "$override" <<EOF
  mockserver:
    image: $mock_image
    environment:
      MOCKSERVER_INITIALIZATION_JSON_PATH: /config/init.json
    volumes:
      - type: bind
        source: $mock_config
        target: /config/init.json
        read_only: true
EOF
fi

sample_commit=$(git -C "$(dirname -- "$sample")" rev-parse HEAD 2>/dev/null || printf 'unknown')
printf 'Sample commit: %s\n' "$sample_commit"
printf 'Sample blob: %s\n' "$(git hash-object -- "$sample")"
phase=compose-config
"${compose[@]}" config --quiet
image=$("${compose[@]}" config --format json | jq -er --arg service "$service" '.services[$service].image')
printf 'Image reference: %s\n' "$image"

phase=image-pull
"${compose[@]}" pull --quiet
pulled_digests=$(docker image inspect --format '{{json .RepoDigests}}' "$image")
printf 'Pulled image digests: %s\n' "$pulled_digests"

compose_started=true
if [[ $component == issuer ]]; then
    phase=mockserver
    "${compose[@]}" up --wait --wait-timeout 45 --pull never mockserver
fi

phase=startup
deadline=$((SECONDS + 120))
"${compose[@]}" up --detach --pull never
app_container=$("${compose[@]}" ps --all --quiet "$service")
db_container=$("${compose[@]}" ps --all --quiet "$database")
app_image=$(docker inspect --format '{{.Image}}' "$app_container")
app_digests=$(docker image inspect --format '{{json .RepoDigests}}' "$app_image")
printf 'Image executed: %s %s\n' "$app_image" "$app_digests"
base_url="http://$("${compose[@]}" port "$service" 8080)"

http_request() {
    local path=$1
    shift
    http_status=$(curl --noproxy '*' --silent --connect-timeout 2 --max-time 10 --output "$body" --write-out '%{http_code}' \
        "$@" "$base_url$path") && [[ $http_status == 200 ]]
}

expect_http_ok() {
    http_request "$@" || fail "$1 expected HTTP 200, got ${http_status:-no response}"
}

phase=readiness
until [[ $(docker inspect --format '{{.State.Health.Status}}' "$db_container") == healthy ]] &&
    http_request /actuator/health/readiness --max-time 3 && jq -e '.status == "UP"' "$body" > /dev/null; do
    case "$(docker inspect --format '{{.State.Status}}' "$app_container")" in
        exited|dead) fail "Application container stopped before readiness" ;;
    esac
    (( SECONDS < deadline )) || fail "PostgreSQL or application readiness timed out after 120 seconds"
    sleep 2
done
printf 'PostgreSQL and application are ready.\n'

created_id() {
    jq -er --arg id "$1" --arg link "$2" '
        select(.[$link] | strings | length > 0)
        | .[$id] | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"; "i"))
    ' "$body"
}

phase=metadata
if [[ $component == issuer ]]; then
    expect_http_ok /.well-known/openid-credential-issuer
    jq -e '.credential_configurations_supported["my-test-vc"].format == "dc+sd-jwt"' "$body" > /dev/null ||
        fail "Issuer metadata does not advertise my-test-vc as dc+sd-jwt"

    phase=create-offer
    expect_http_ok /management/api/credentials --header 'Content-Type: application/json' --data '{
        "metadata_credential_supported_id": ["my-test-vc"],
        "credential_subject_data": {"given_name": "Sample", "family_name": "Test", "birth_date": "1990-01-01"},
        "offer_validity_seconds": 300,
        "status_lists": []
    }'
    management_id=$(created_id management_id offer_deeplink) || fail "Expected a management_id and offer_deeplink"

    phase=read-offer
    expect_http_ok "/management/api/credentials/$management_id/status"
    jq -e '.status == "OFFERED"' "$body" > /dev/null || fail "Expected offer status OFFERED"
    outcome='Credential offer is OFFERED.'
else
    expect_http_ok /oid4vp/api/openid-client-metadata.json
    jq -e '.client_name == "DEV Demo Verifier (Base)"' "$body" > /dev/null ||
        fail "Verifier metadata does not expose the sample client_name"

    phase=create-verification
    expect_http_ok /management/api/verifications --header 'Content-Type: application/json' --data '{
        "jwt_secured_authorization_request": true,
        "response_mode": "direct_post.jwt",
        "dcql_query": {"credentials": [{"id": "sample", "format": "dc+sd-jwt", "meta": {"vct_values": ["betaid-sdjw-v2"]}}]}
    }'
    verification_id=$(created_id id verification_deeplink) || fail "Expected an id and verification_deeplink"

    phase=read-verification
    expect_http_ok "/management/api/verifications/$verification_id"
    jq -e --arg id "$verification_id" '.id == $id and .state == "PENDING"' "$body" > /dev/null ||
        fail "Expected the created verification in state PENDING"
    outcome='Verification is PENDING.'
fi
