#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077

usage() {
    printf 'Usage: %s <issuer|verifier> <sample.compose.yml>\n' "$0" >&2
    printf '       %s pair <issuer-sample> <verifier-sample>\n' "$0" >&2
    exit 2
}

component=${1:-}
case "$component" in
    pair) [[ $# == 3 ]] || usage ;;
    issuer|verifier) [[ $# == 2 ]] || usage ;;
    *) usage ;;
esac

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
phase=preflight
compose_started=false
live=${SAMPLE_LIVE_REGISTRIES:-false}
trusted=${SAMPLE_TRUSTED_REGISTRIES:-false}
sandbox_host_override=${SAMPLE_SANDBOX_HOST_OVERRIDE:-false}
live_lock_acquired=false

fail() {
    printf 'FAIL [%s/%s] %s\n' "$component" "$phase" "$*" >&2
    exit 1
}

[[ $live == true || $live == false ]] || fail 'Invalid registry mode'
[[ $trusted == true || $trusted == false ]] || fail 'Invalid trusted mode'
[[ $sandbox_host_override == true || $sandbox_host_override == false ]] || fail 'Invalid Sandbox host override'
if "$sandbox_host_override" && ! "$trusted"; then fail 'The Sandbox host override is only for trusted diagnostic runs'; fi
if "$trusted" && ! "$live"; then fail 'TP2.0 requires real Sandbox registries'; fi
if "$live" && [[ $component != pair ]]; then fail 'Real registries require the paired Wallet journey'; fi
issuer_tag=${ISSUER_IMAGE_TAG:-stable}
verifier_tag=${VERIFIER_IMAGE_TAG:-stable}
for tag in "$issuer_tag" "$verifier_tag"; do
    [[ $tag =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || fail 'Invalid image tag'
done
for command in docker curl jq git; do
    command -v "$command" > /dev/null || fail "Required command is missing: $command"
done
project="swiyu-sample-$component-$$-$RANDOM"
if "$live"; then project=swiyu-sample-live; fi
work_dir=$(mktemp -d)
body="$work_dir/response.json"
maven_log="$work_dir/maven.log"
compose_log="$work_dir/compose.log"
compose=(docker compose --progress quiet --env-file /dev/null --project-name "$project")

run_compose() {
    if "$live"; then
        "${compose[@]}" "$@" >> "$compose_log" 2>&1
    else
        "${compose[@]}" "$@"
    fi
}

write_diagnostics() {
    local log_dir="$repo_root/target/sample-logs"
    if "$live"; then
        # Never place real registry diagnostics inside a repository or public artifact.
        log_dir="$live_state_dir/logs"
        mkdir -p -- "$log_dir" || return
        chmod 700 "$log_dir" || return
        local private_log="$log_dir/$project-$(date +%Y%m%d-%H%M%S).log"
        {
            cat -- "$compose_log" "$maven_log" 2>/dev/null || true
            if "$compose_started"; then
                "${compose[@]}" ps --all || true
                "${compose[@]}" logs --no-color --tail 250 || true
            fi
        } > "$private_log" 2>&1 || return
        chmod 600 "$private_log"
        printf '[Compose] Private local diagnostics saved (not uploaded)\n' >&2
        return
    fi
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
        if "$compose_started" || ( "$live" && "$live_lock_acquired" ); then
            write_diagnostics || printf '[Compose] Could not save diagnostics for %s\n' "$project" >&2
        fi
    fi
    if "$compose_started"; then
        printf '[Compose] Cleaning up the sample project\n'
        local cleanup_failed=false
        if "$live"; then
            run_compose down || cleanup_failed=true
        else
            run_compose down --volumes || cleanup_failed=true
        fi
        if "$cleanup_failed"; then
            printf 'FAIL [%s/cleanup] Docker Compose could not remove project %s\n' "$component" "$project" >&2
            printf 'Failed phase: %s/cleanup (exit 1)\n' "$component" >&2
            status=1
        fi
    fi
    if "$live_lock_acquired"; then rmdir -- "$live_lock"; fi
    rm -rf -- "$work_dir"
    if (( status == 0 )); then
        printf 'PASS [%s] %s\n' "$component" "$outcome"
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if "$live"; then
    registry_env=${SAMPLE_REGISTRY_ENV:-"$HOME/.config/swiyu/sample-tests/registry.env"}
    [[ -f $registry_env && ! -L $registry_env && -O $registry_env ]] || fail 'Private registry configuration is missing or not owned by the current user'
    if [[ $(uname -s) == Darwin ]]; then
        permissions=$(stat -f '%Lp' "$registry_env")
    else
        permissions=$(stat -c '%a' "$registry_env")
    fi
    [[ $permissions == 600 ]] || fail 'The registry configuration must have permissions 600'
    config_dir=$(cd -- "$(dirname -- "$registry_env")" && pwd -P)
    registry_env="$config_dir/$(basename -- "$registry_env")"
    [[ $config_dir != "$repo_root" && $config_dir != "$repo_root/"* ]] || fail 'Keep the live registry configuration outside the repository'
    live_state_dir=$config_dir
    # Preserve the existing default local database; other env files receive their own state and volume.
    if [[ $registry_env != "$HOME/.config/swiyu/sample-tests/registry.env" ]]; then
        state_id=$(printf '%s' "$registry_env" | git hash-object --stdin)
        state_id=${state_id:0:12}
        project="swiyu-sample-live-$state_id"
        live_state_dir="$config_dir/.sample-state-$state_id"
        mkdir -p -- "$live_state_dir"
        chmod 700 "$live_state_dir"
        compose=(docker compose --progress quiet --env-file /dev/null --project-name "$project")
    fi
    live_lock="$live_state_dir/.sample-run-lock"
    mkdir -- "$live_lock" || fail 'A live sample run is already active'
    live_lock_acquired=true
    # The operator supplies this trusted shell configuration locally; its content is never printed.
    source "$registry_env" > /dev/null 2>&1 || fail 'Could not load private registry configuration'
    for name in ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD DID_SDJWT_VERIFICATION_METHOD VERIFIER_DID \
        DID_VERIFICATION_METHOD SDJWT_KEY_FILE STATUS_LIST_KEY_FILE SIGNING_KEY_FILE SWIYU_PARTNER_ID \
        ISSUER_CUSTOMER_KEY ISSUER_CUSTOMER_SECRET ISSUER_ACCESS_TOKEN ISSUER_REFRESH_TOKEN \
        SWIYU_STATUS_REGISTRY_API_URL SWIYU_STATUS_REGISTRY_TOKEN_URL; do
        [[ -n ${!name:-} ]] || fail "Missing live configuration: $name"
    done
    for key_file in "$SDJWT_KEY_FILE" "$STATUS_LIST_KEY_FILE" "$SIGNING_KEY_FILE"; do
        [[ -f $key_file && -r $key_file ]] || fail 'A signing key file is missing or unreadable'
    done
    [[ ${SWIYU_STATUS_REGISTRY_API_URL%/} == https://status-reg-api.trust-infra.swiyu-int.admin.ch ]] || fail 'Only the Sandbox Status Registry is supported'
    [[ $SWIYU_STATUS_REGISTRY_TOKEN_URL == https://keymanager-prd.api.admin.ch/keycloak/realms/APIGW/protocol/openid-connect/token ]] || fail 'Unexpected token renewal endpoint'
    for did in "$ISSUER_ID" "$VERIFIER_DID"; do
        [[ $did == did:webvh:*:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:* ]] || fail 'Only Sandbox did:webvh identities are supported'
    done
    identity_hash=$(printf '%s\n' "$SWIYU_PARTNER_ID" "$ISSUER_ID" | git hash-object --stdin)
    if [[ -f "$live_state_dir/identity.sha" ]]; then
        [[ $(cat "$live_state_dir/identity.sha") == "$identity_hash" ]] || fail 'The configuration identity does not match the persisted issuer state'
    else
        printf '%s\n' "$identity_hash" > "$live_state_dir/identity.sha"
    fi
    if "$trusted"; then
        for name in VERIFIER_CUSTOMER_KEY VERIFIER_CUSTOMER_SECRET VERIFIER_REFRESH_TOKEN SWIYU_TMS_AUTHORING_URL SWIYU_TMS_OAUTH_TOKEN_URL; do
            [[ -n ${!name:-} ]] || fail "Missing trusted configuration: $name"
        done
        [[ ${SWIYU_TMS_AUTHORING_URL%/} == https://trust-reg-api.trust-infra.swiyu-int.admin.ch ]] || fail 'Only the Sandbox TMS is supported'
        [[ $SWIYU_TMS_OAUTH_TOKEN_URL == "$SWIYU_STATUS_REGISTRY_TOKEN_URL" ]] || fail 'Unexpected TMS token renewal endpoint'
        verifier_hash=$(printf '%s\n' "$SWIYU_PARTNER_ID" "$VERIFIER_DID" | git hash-object --stdin)
        if [[ -f "$live_state_dir/verifier-identity.sha" ]]; then
            [[ $(cat "$live_state_dir/verifier-identity.sha") == "$verifier_hash" ]] || fail 'The Verifier identity does not match its persisted TMS state'
        else
            printf '%s\n' "$verifier_hash" > "$live_state_dir/verifier-identity.sha"
        fi
        printf '[Sample flow] Using real Sandbox DID, Status and TP2.0 Trust registries\n'
        if "$sandbox_host_override"; then
            printf '[Sample flow] Diagnostic: explicit Sandbox registry allowlist for the Issuer\n'
        fi
    else
        printf '[Sample flow] Using real Sandbox DID and Status registries (TP2.0 onboarding not required)\n'
    fi
else
    fixtures=$(
        unset ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD DID_SDJWT_VERIFICATION_METHOD
        unset VERIFIER_DID DID_VERIFICATION_METHOD
        docker compose --env-file /dev/null --file "$repo_root/compose.yaml" config --format json
    )
fi

# Render each sample separately because each supplies its own EXTERNAL_URL.
prepare_sample() (
    local sample_component=$1 sample_path=$2
    local service database name value sample_commit sample image_tag sample_env
    local fixture_variables=()
    local override="$work_dir/$sample_component.override.yaml"
    [[ -f "$sample_path" ]] || fail "Sample file not found: $sample_path"
    sample=$(cd -- "$(dirname -- "$sample_path")" && pwd)/$(basename -- "$sample_path")
    sample_env="$(dirname -- "$sample")/.env"
    [[ -f $sample_env ]] || sample_env=/dev/null
    local sample_compose=(docker compose --progress quiet --env-file "$sample_env" --project-name "$project")

    if [[ $sample_component == issuer ]]; then
        service=swiyu-issuer-service
        database=postgres
        image_tag=$issuer_tag
        fixture_variables=(ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD STATUS_LIST_KEY
            DID_SDJWT_VERIFICATION_METHOD SDJWT_KEY SWIYU_PARTNER_ID SWIYU_STATUS_REGISTRY_CUSTOMER_KEY
            SWIYU_STATUS_REGISTRY_CUSTOMER_SECRET SWIYU_STATUS_REGISTRY_BOOTSTRAP_REFRESH_TOKEN
            SWIYU_STATUS_REGISTRY_TOKEN_URL SWIYU_STATUS_REGISTRY_API_URL)
    else
        service=verifier-service
        database=verifier_postgres
        image_tag=$verifier_tag
        fixture_variables=(VERIFIER_DID DID_VERIFICATION_METHOD SIGNING_KEY)
    fi

    if "$live"; then
        if [[ $sample_component == issuer ]]; then
            export ISSUER_ID DID_STATUS_LIST_VERIFICATION_METHOD DID_SDJWT_VERIFICATION_METHOD SWIYU_PARTNER_ID
            export SWIYU_STATUS_REGISTRY_API_URL SWIYU_STATUS_REGISTRY_TOKEN_URL
            export SWIYU_STATUS_REGISTRY_CUSTOMER_KEY="$ISSUER_CUSTOMER_KEY"
            export SWIYU_STATUS_REGISTRY_CUSTOMER_SECRET="$ISSUER_CUSTOMER_SECRET"
            export SWIYU_STATUS_REGISTRY_BOOTSTRAP_REFRESH_TOKEN="$ISSUER_REFRESH_TOKEN"
            export SWIYU_STATUS_REGISTRY_ACCESS_TOKEN="$ISSUER_ACCESS_TOKEN"
            SDJWT_KEY=$(cat -- "$SDJWT_KEY_FILE")
            STATUS_LIST_KEY=$(cat -- "$STATUS_LIST_KEY_FILE")
            export SDJWT_KEY STATUS_LIST_KEY
        else
            SIGNING_KEY=$(cat -- "$SIGNING_KEY_FILE")
            export VERIFIER_DID DID_VERIFICATION_METHOD SIGNING_KEY
            if "$trusted"; then
                export SWIYU_TMS_AUTHORING_URL SWIYU_TMS_OAUTH_TOKEN_URL
                export SWIYU_TMS_OAUTH_CLIENT_ID="$VERIFIER_CUSTOMER_KEY"
                export SWIYU_TMS_OAUTH_CLIENT_SECRET="$VERIFIER_CUSTOMER_SECRET"
                export SWIYU_TMS_BOOTSTRAP_REFRESH_TOKEN="$VERIFIER_REFRESH_TOKEN"
            fi
        fi
    else
        for name in "${fixture_variables[@]}"; do
            value=$(jq -er --arg service "$service" --arg name "$name" \
                '.services[$service].environment[$name] | strings | select(length > 0)' <<< "$fixtures") ||
                fail "Missing test fixture: $name"
            export "$name=$value"
        done
        export SWIYU_STATUS_REGISTRY_ACCESS_TOKEN=local-sample-token
    fi
    export EXTERNAL_URL="https://$sample_component.example.test"
    if [[ $component == pair ]]; then
        export EXTERNAL_URL="http://$sample_component.example.test"
    fi
    export SPRING_APPLICATION_NAME="swiyu-sample-$sample_component"

    cat > "$override" <<EOF
services:
  $database:
    ports: !reset []
EOF
    if "$trusted" && [[ $sample_component == verifier ]]; then
        # Preserve rotated TMS tokens and registered vqPS between trusted local runs.
        cat >> "$override" <<'EOF'
    volumes:
      - verifier_db_data:/var/lib/postgresql/data
EOF
    fi
    cat >> "$override" <<EOF
  $service:
    image: ghcr.io/swiyu-admin-ch/swiyu-$sample_component:$image_tag
    platform: linux/amd64
    ports: !override
      - "127.0.0.1::8080"
EOF
    if "$live"; then
        cat >> "$override" <<'EOF'
    environment:
      LOGGING_LEVEL_CH_ADMIN_BJ_SWIYU: INFO
EOF
        if "$trusted"; then
            cat >> "$override" <<'EOF'
      SWIYU_TRUST_REGISTRY_API_URL: https://trust-reg.trust-infra.swiyu-int.admin.ch
EOF
            if "$sandbox_host_override" && [[ $sample_component == issuer ]]; then
                cat >> "$override" <<'EOF'
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_0: trust-reg.trust-infra.swiyu-int.admin.ch
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_1: status-reg.trust-infra.swiyu-int.admin.ch
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_2: identifier-reg.trust-infra.swiyu-int.admin.ch
EOF
            fi
        else
            cat >> "$override" <<'EOF'
      SWIYU_TRUST_REGISTRY_API_URL: ""
EOF
        fi
        if [[ $sample_component == verifier ]]; then
            cat >> "$override" <<'EOF'
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_0: identifier-reg.trust-infra.swiyu-int.admin.ch
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_1: status-reg.trust-infra.swiyu-int.admin.ch
      ADDITIONAL_AUDIT_INFORMATION_CREDENTIAL_EVALUATION_ENABLED: "true"
EOF
            if "$trusted"; then
                cat >> "$override" <<'EOF'
      SWIYU_TRUST_ISSUER_DID: did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37
      SWIYU_TMS_AUTHORING_URL: ${SWIYU_TMS_AUTHORING_URL}
      SWIYU_TMS_OAUTH_TOKEN_URL: ${SWIYU_TMS_OAUTH_TOKEN_URL}
      SWIYU_TMS_OAUTH_CLIENT_ID: ${SWIYU_TMS_OAUTH_CLIENT_ID}
      SWIYU_TMS_OAUTH_CLIENT_SECRET: ${SWIYU_TMS_OAUTH_CLIENT_SECRET}
      SWIYU_TMS_BOOTSTRAP_REFRESH_TOKEN: ${SWIYU_TMS_BOOTSTRAP_REFRESH_TOKEN}
volumes:
  verifier_db_data:
EOF
            else
                cat >> "$override" <<'EOF'
      SWIYU_TRUST_ISSUER_DID: ""
      SWIYU_TMS_AUTHORING_URL: ""
EOF
            fi
        fi
    elif [[ $component == pair && $sample_component == verifier ]]; then
        cat >> "$override" <<'EOF'
    environment:
      APPLICATION_ACCEPTED_REGISTRY_HOSTS_0: mockserver
      URL_REWRITE_MAPPING: '{"https://mockserver":"http://mockserver"}'
EOF
    fi
    if ! "$live" && [[ $sample_component == issuer ]]; then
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
    # The shipped .env is used for sample defaults; missing sample settings are not synthesized.
    if "$live"; then
        "${sample_compose[@]}" --file "$sample" --file "$override" config --format json > "$work_dir/$sample_component.json" 2>> "$compose_log"
    else
        "${sample_compose[@]}" --file "$sample" --file "$override" config --format json > "$work_dir/$sample_component.json"
    fi
)

phase=compose-config
if [[ $component == pair ]]; then
    prepare_sample issuer "$2"
    prepare_sample verifier "$3"
    sample_configs=("$work_dir/issuer.json" "$work_dir/verifier.json")
else
    prepare_sample "$component" "$2"
    sample_configs=("$work_dir/$component.json")
fi
for sample_config in "${sample_configs[@]}"; do
    compose+=(--file "$sample_config")
    image=$(jq -er '.services["swiyu-issuer-service"].image // .services["verifier-service"].image' "$sample_config")
    printf 'Image reference: %s\n' "$image"
done

run_compose config --quiet

phase=image-pull
printf '[Compose] Pulling the application images and their dependencies\n'
run_compose pull --quiet

compose_started=true
if ! "$live" && [[ $component != verifier ]]; then
    phase=mockserver
    printf '[Compose] Starting MockServer with the local DID and registry fixtures\n'
    "${compose[@]}" up --wait --wait-timeout 45 --pull never mockserver
fi

phase=startup
deadline=$((SECONDS + 120))
printf '[Compose] Starting the sample applications and their PostgreSQL databases\n'
run_compose up --detach --pull never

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
        flow_options=(-Dsample.live=false)
        if "$live"; then
            flow_options=(-Dsample.live=true -Dsample.status-list-state="$live_state_dir/status-list.id")
        fi
        if "$trusted"; then
            flow_options+=(-Dsample.trusted=true -Dsample.verifier.did="$VERIFIER_DID" \
                -Dsample.issuer.key.id="$DID_SDJWT_VERIFICATION_METHOD" -Dsample.verifier.key.id="$DID_VERIFICATION_METHOD")
        fi
        (
            cd -- "$repo_root"
            unset ISSUER_CUSTOMER_KEY ISSUER_CUSTOMER_SECRET ISSUER_ACCESS_TOKEN ISSUER_REFRESH_TOKEN
            unset VERIFIER_CUSTOMER_KEY VERIFIER_CUSTOMER_SECRET VERIFIER_ACCESS_TOKEN VERIFIER_REFRESH_TOKEN
            ./mvnw -B -q --no-transfer-progress -pl test-wallet-application -am test \
                -Dtest=SampleComposeFlowTest -Dsurefire.failIfNoSpecifiedTests=false \
                -Dsample.compose=true -Dsample.issuer.url="$issuer_url" \
                -Dsample.verifier.url="$verifier_url" -Dsample.issuer.did="$issuer_did" "${flow_options[@]}"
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
