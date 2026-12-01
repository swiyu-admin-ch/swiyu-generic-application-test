#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: %s <issuer|verifier> <sample.compose.yml> [--image <reference>]\n' "$0" >&2
    printf '       %s pair <issuer-sample> <verifier-sample> <issuer-image> <verifier-image>\n' "$0" >&2
    exit 2
}

component=${1:-}
case "$component" in
    pair) [[ $# == 5 && -n $4 && -n $5 ]] || usage ;;
    issuer|verifier)
        [[ $# == 2 || $# == 4 ]] || usage
        [[ $# == 2 || ( $3 == --image && -n $4 ) ]] || usage
        ;;
    *) usage ;;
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
project="swiyu-sample-$component-$$-$RANDOM"
work_dir=$(mktemp -d)
body="$work_dir/response.json"
maven_log="$work_dir/maven.log"
compose=(docker compose --progress quiet --env-file /dev/null --project-name "$project")

write_diagnostics() {
    local log_dir="$repo_root/target/sample-logs"
    local log_file="$log_dir/$project.log"
    mkdir -p -- "$log_dir" || return
    {
        if [[ -s "$maven_log" ]]; then
            printf '\n--- Maven and Wallet test output ---\n'
            cat -- "$maven_log"
        fi
        printf '\n--- Compose status and container logs ---\n'
        "${compose[@]}" ps --all || true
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
        ' || true
    } > "$log_file" 2>&1 || return
    printf '[Compose] Diagnostic log: %s\n' "$log_file" >&2
}

cleanup() {
    local status=$?
    if (( status != 0 )); then
        printf 'Failed phase: %s/%s (exit %s)\n' "$component" "$phase" "$status" >&2
        if "$compose_started"; then
            write_diagnostics || printf '[Compose] Could not save diagnostics for %s\n' "$project" >&2
        fi
    fi
    if "$compose_started"; then
        printf '[Compose] Cleaning up the sample project\n'
        if ! "${compose[@]}" down --volumes; then
            printf 'FAIL [%s/cleanup] Docker Compose could not remove project %s\n' "$component" "$project" >&2
            status=1
        fi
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

# Use the local identity fixtures. The checked-in sample .env files contain user placeholders.
fixtures=$(
    unset ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD DID_SDJWT_VERIFICATION_METHOD
    unset VERIFIER_DID DID_VERIFICATION_METHOD
    docker compose --env-file /dev/null --file "$repo_root/compose.yaml" config --format json
)

# Render each sample separately because each supplies its own EXTERNAL_URL.
prepare_sample() (
    local sample_component=$1 sample_path=$2 image_override=$3
    local service database name value sample_commit sample
    local fixture_variables=()
    local override="$work_dir/$sample_component.override.yaml"
    [[ -f "$sample_path" ]] || fail "Sample file not found: $sample_path"
    sample=$(cd -- "$(dirname -- "$sample_path")" && pwd)/$(basename -- "$sample_path")

    if [[ $sample_component == issuer ]]; then
        service=swiyu-issuer-service
        database=postgres
        fixture_variables=(ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD STATUS_LIST_KEY
            DID_SDJWT_VERIFICATION_METHOD SDJWT_KEY SWIYU_PARTNER_ID SWIYU_STATUS_REGISTRY_CUSTOMER_KEY
            SWIYU_STATUS_REGISTRY_CUSTOMER_SECRET SWIYU_STATUS_REGISTRY_BOOTSTRAP_REFRESH_TOKEN
            SWIYU_STATUS_REGISTRY_TOKEN_URL SWIYU_STATUS_REGISTRY_API_URL)
    else
        service=verifier-service
        database=verifier_postgres
        fixture_variables=(VERIFIER_DID DID_VERIFICATION_METHOD SIGNING_KEY)
    fi

    for name in "${fixture_variables[@]}"; do
        value=$(jq -er --arg service "$service" --arg name "$name" \
            '.services[$service].environment[$name] | strings | select(length > 0)' <<< "$fixtures") ||
            fail "Missing test fixture: $name"
        export "$name=$value"
    done
    export EXTERNAL_URL="https://$sample_component.example.test"
    if [[ $component == pair ]]; then
        export EXTERNAL_URL="http://$sample_component.example.test"
    fi
    export SPRING_APPLICATION_NAME="swiyu-sample-$sample_component"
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
    if [[ $component == pair && $sample_component == verifier ]]; then
        cat >> "$override" <<'EOF'
    environment:
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_0: mockserver
      URL_REWRITE_MAPPING: '{"https://mockserver":"http://mockserver"}'
EOF
    fi
    if [[ $sample_component == issuer ]]; then
        local mock_image mock_config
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
    printf 'Sample commit: %s %s (blob %s)\n' "$sample_component" "$sample_commit" "$(git hash-object -- "$sample")"
    "${compose[@]}" --file "$sample" --file "$override" config --format json > "$work_dir/$sample_component.json"
)

phase=compose-config
if [[ $component == pair ]]; then
    prepare_sample issuer "$2" "$4"
    prepare_sample verifier "$3" "$5"
    sample_configs=("$work_dir/issuer.json" "$work_dir/verifier.json")
else
    prepare_sample "$component" "$2" "${4:-}"
    sample_configs=("$work_dir/$component.json")
fi
for sample_config in "${sample_configs[@]}"; do
    compose+=(--file "$sample_config")
    image=$(jq -er '.services["swiyu-issuer-service"].image // .services["verifier-service"].image' "$sample_config")
    printf 'Image reference: %s\n' "$image"
done

"${compose[@]}" config --quiet

phase=image-pull
printf '[Compose] Pulling the application images and their dependencies\n'
"${compose[@]}" pull --quiet

compose_started=true
if [[ $component != verifier ]]; then
    phase=mockserver
    printf '[Compose] Starting MockServer with the local DID and registry fixtures\n'
    "${compose[@]}" up --wait --wait-timeout 45 --pull never mockserver
fi

phase=startup
deadline=$((SECONDS + 120))
printf '[Compose] Starting the sample applications and their PostgreSQL databases\n'
"${compose[@]}" up --detach --pull never

http_request() {
    local path=$1
    shift
    http_status=$(curl --noproxy '*' --silent --connect-timeout 2 --max-time 10 --output "$body" --write-out '%{http_code}' \
        "$@" "$base_url$path") && [[ $http_status == 200 ]]
}

expect_http_ok() {
    http_request "$@" || fail "$1 expected HTTP 200, got ${http_status:-no response}"
}

wait_for_readiness() {
    local service=$1 database=$2
    local app_container db_container app_image app_digests
    phase="readiness/$service"
    printf '[Compose] Waiting for %s and its PostgreSQL database\n' "$service"
    app_container=$("${compose[@]}" ps --all --quiet "$service")
    db_container=$("${compose[@]}" ps --all --quiet "$database")
    app_image=$(docker inspect --format '{{.Image}}' "$app_container")
    app_digests=$(docker image inspect --format '{{join .RepoDigests ", "}}' "$app_image")
    printf 'Image executed: %s %s\n' "$service" "${app_digests:-$app_image}"
    local address
    address=$("${compose[@]}" port "$service" 8080)
    base_url="http://$address"

    until [[ $(docker inspect --format '{{.State.Health.Status}}' "$db_container") == healthy ]] &&
        http_request /actuator/health/readiness --max-time 3 && jq -e '.status == "UP"' "$body" > /dev/null; do
        case "$(docker inspect --format '{{.State.Status}}' "$app_container")" in
            exited|dead) fail "Application container stopped before readiness" ;;
        esac
        (( SECONDS < deadline )) || fail "PostgreSQL or application readiness timed out after 120 seconds"
        sleep 2
    done
    printf '[Compose] %s and its PostgreSQL database are ready\n' "$service"
}

case "$component" in
    issuer) wait_for_readiness swiyu-issuer-service postgres ;;
    verifier) wait_for_readiness verifier-service verifier_postgres ;;
    pair)
        wait_for_readiness swiyu-issuer-service postgres
        issuer_url=$base_url
        wait_for_readiness verifier-service verifier_postgres
        verifier_url=$base_url
        issuer_did=$(jq -er '.services["swiyu-issuer-service"].environment.ISSUER_ID' "$work_dir/issuer.json")

        phase=wallet-flow
        printf '[Sample flow] Starting the OID4VCI issuance and OID4VP presentation\n'
        (
            cd -- "$repo_root"
            ./mvnw -B -q --no-transfer-progress -pl test-wallet-application -am test \
                -Dtest=SampleComposeFlowTest -Dsurefire.failIfNoSpecifiedTests=false \
                -Dsample.compose=true -Dsample.issuer.url="$issuer_url" \
                -Dsample.verifier.url="$verifier_url" -Dsample.issuer.did="$issuer_did"
        ) 2>&1 | tee "$maven_log" | awk '
            match($0, /\[(OID4VCI|OID4VP|Wallet HTTP)\] /) {
                print substr($0, RSTART)
                fflush()
            }
        '
        outcome='Credential issued and verified. Issuer is ISSUED and Verifier is SUCCESS.'
        exit 0
        ;;
esac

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
