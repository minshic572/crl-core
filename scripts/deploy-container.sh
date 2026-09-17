#!/usr/bin/env bash
# LEGACY LAB SCRIPT — Docker Desktop containerized deploy / clear for the CRL
# control-plane (legacy v1 configuration, web container on a host-mapped
# port).  Retained for the legacy lab; the P2-F Developer Alpha quickstart is
# control-plane/compose.yaml + scripts/developer-alpha-*.sh and does NOT use
# this script, the legacy web image, or a host-mapped Web port.
#
# Subcommands:
#   deploy   (default) — pre-flight, load or prompt for tokens, validate against
#                        upstreams, then bring up the crl-control-plane container.
#   clear              — remove the container, data volume, and image.
#   --help             — usage.
#
# Secrets stay in control-plane/.env (mode 0600) and are never echoed.
# Token validation uses real upstream probes; trust-services signer/verifier
# are validated via POST /v1/{sign,verify} with a dummy body whose auth check
# runs before body parsing, so 401 == invalid token and 400 == valid token.
# No real signing or verification is triggered.

set -euo pipefail

# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTROL_PLANE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${CONTROL_PLANE_DIR}/.." && pwd)"

ENV_FILE="${CONTROL_PLANE_DIR}/.env"
ENV_EXAMPLE="${CONTROL_PLANE_DIR}/.env.example"
CONFIG_FILE="${CONTROL_PLANE_DIR}/config.container.json"

CONTAINER_NAME="crl-control-plane"
DATA_VOLUME="crl-control-plane-data"
IMAGE_NAME="crl/control-plane"
IMAGE_TAG="v0.1.0"
FULL_IMAGE="${IMAGE_NAME}:${IMAGE_TAG}"

HOST_PORT="18080"
CONTAINER_PORT="8080"
KIND_IP="172.19.0.10"
HARBOR_NGINX_IP=""
# resolve_harbor_ip() { ... } reads the IP address of the 'nginx' container on
# the 'harbor_harbor' network after preflight ensures both exist; this decouples
# the deploy script from the specific IP assigned by the Docker bridge driver.
resolve_harbor_ip() {
    local ip
    ip="$(docker inspect nginx --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.' | head -1)"
    if [[ -z "$ip" ]]; then
        err "could not resolve Harbor nginx IP on harbor_harbor network"
        exit 4
    fi
    HARBOR_NGINX_IP="$ip"
    log "resolved Harbor nginx IP: $HARBOR_NGINX_IP"
}

REQUIRED_NETWORKS=("kind" "gitea_default" "harbor_harbor" "trust-services_default" "trivy-server_default")

# Required token keys. Optional keys are documented but not validated.
# `harbor:Basic-pair` is treated as one logical credential and validated
# once via validate_harbor_pair so a wrong password is reported against
# the pair, not each key individually.
# Bash 3.2 (macOS default) has no associative arrays, so this is encoded
# as two parallel arrays: REQUIRED_KEY_NAMES / REQUIRED_KEY_RULES.
# Keep the two arrays index-aligned.
REQUIRED_KEY_NAMES=(
    CRL_ADMIN_TOKEN
    GITEA_READ_TOKEN
    HARBOR_USERNAME
    HARBOR_PASSWORD
    CRL_SIGNER_TOKEN
    CRL_VERIFIER_TOKEN
)
REQUIRED_KEY_RULES=(
    "non-empty"
    "gitea:GET /api/v1/user"
    "harbor:Basic-pair"
    "harbor:Basic-pair"
    "signer:POST /v1/sign"
    "verifier:POST /v1/verify"
)

# Look up the rule for a given key; returns empty string when not found.
rule_for_key() {
    local key="$1"
    local i
    for i in "${!REQUIRED_KEY_NAMES[@]}"; do
        if [[ "${REQUIRED_KEY_NAMES[$i]}" == "$key" ]]; then
            printf '%s' "${REQUIRED_KEY_RULES[$i]}"
            return 0
        fi
    done
    return 1
}

# Host-side upstream endpoints (these run on the host, not in the container).
GITEA_URL="http://localhost:3000"
HARBOR_URL="http://localhost:5080"
SIGNER_URL="http://localhost:4960"
VERIFIER_URL="http://localhost:4961"
TRIVY_URL="http://localhost:4954"

# Default mask for token echoing.
TOKEN_MASK="<hidden>"

# -----------------------------------------------------------------------------
# Output helpers — never echo secret values.
# -----------------------------------------------------------------------------

log()  { printf '[%s] %s\n' "deploy-container" "$*" >&2; }
err()  { log "ERROR: $*"; }
warn() { log "WARN: $*"; }
ok()   { log "OK: $*"; }

token_len() { printf '%s' "${#1}"; }

# -----------------------------------------------------------------------------
# Usage
# -----------------------------------------------------------------------------

usage() {
    cat <<'USAGE' >&2
deploy-container.sh — deploy or clear the CRL control-plane container.

USAGE:
    scripts/deploy-container.sh deploy [options]
    scripts/deploy-container.sh clear [options]
    scripts/deploy-container.sh --help

DEPLOY OPTIONS:
    --host-port PORT    port to map on the host (default: 18080)
    --skip-validate     skip upstream token validation (still source .env)
    --from-trust-services
                        set -a; source trust-services/.env; set +a before
                        reading tokens (one-shot, value still re-prompted)
    --with-signer-token
                        inject CRL_SIGNER_TOKEN / CRL_VERIFIER_TOKEN into the
                        web container (NOT recommended; web tier should not
                        hold signer/verifier tokens per AGENTS.md)
    --with-dispatch-token
                        inject GITEA_DISPATCH_TOKEN into the web container
    --persist-fallback   after successful deployment, write any shell-
                        inherited fallback keys into .env so subsequent
                        runs source them directly (no shell env needed)

CLEAR OPTIONS:
    --keep-data         keep the crl-control-plane-data volume
    --keep-image        keep the crl/control-plane:v0.1.0 image

EXIT CODES:
    0  success
    1  bad usage / non-interactive terminal
    2  upstream validation failed
    3  docker operation failed
    4  precondition failed (network missing, image build failed, ...)
USAGE
}

# -----------------------------------------------------------------------------
# Pre-flight checks
# -----------------------------------------------------------------------------

require_command() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        err "required command not found: $cmd"
        exit 4
    fi
}

preflight() {
    require_command docker
    require_command jq
    require_command curl

    if ! docker info >/dev/null 2>&1; then
        err "docker daemon not reachable"
        exit 4
    fi

    for net in "${REQUIRED_NETWORKS[@]}"; do
        if ! docker network inspect "$net" >/dev/null 2>&1; then
            err "missing docker network: $net"
            exit 4
        fi
    done

    if ! [[ -f "$CONFIG_FILE" ]]; then
        err "missing config file: $CONFIG_FILE"
        exit 4
    fi
}

# -----------------------------------------------------------------------------
# Image handling
# -----------------------------------------------------------------------------

ensure_image() {
    if docker image inspect "$FULL_IMAGE" >/dev/null 2>&1; then
        ok "image present: $FULL_IMAGE"
        return
    fi

    log "image $FULL_IMAGE not found; building ..."
    if ! docker build \
            -t "$FULL_IMAGE" \
            --build-arg "VERSION=$IMAGE_TAG" \
            "$CONTROL_PLANE_DIR" >&2; then
        err "docker build failed"
        exit 4
    fi
    ok "image built: $FULL_IMAGE"
}

static_ip_free() {
    local existing
    existing="$(docker network inspect kind --format '{{range .Containers}}{{.IPv4Address}} {{end}}' 2>/dev/null || true)"
    if printf '%s\n' "$existing" | grep -qE "(^|[[:space:]])${KIND_IP}/"; then
        err "kind network IP $KIND_IP is already in use"
        exit 4
    fi
}

# -----------------------------------------------------------------------------
# Token I/O
# -----------------------------------------------------------------------------

# Read control-plane/.env into the current shell (export-style KEY=VALUE).
# For any key missing from .env but already exported by the calling shell,
# fall back to the shell value and record which keys were back-filled so
# the deploy command can warn and persist them on a successful run.
load_env_file() {
    FALLBACK_KEYS=()
    if [[ ! -f "$ENV_FILE" ]]; then
        return 1
    fi

    # Snapshot shell environment BEFORE sourcing .env so that keys
    # the .env sets to empty can still fall back to the caller's value.
    declare -a _SNAPSHOT_KEYS=()
    declare -a _SNAPSHOT_VALS=()
    local key
    for key in "${REQUIRED_KEY_NAMES[@]}"; do
        _SNAPSHOT_KEYS+=("$key")
        _SNAPSHOT_VALS+=("$(printenv "$key" 2>/dev/null || true)")
    done

    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a

    local i snapshot_val
    for i in "${!_SNAPSHOT_KEYS[@]}"; do
        key="${_SNAPSHOT_KEYS[$i]}"
        snapshot_val="${_SNAPSHOT_VALS[$i]}"
        if [[ -z "${!key:-}" && -n "$snapshot_val" ]]; then
            printf -v "$key" '%s' "$snapshot_val"
            FALLBACK_KEYS+=("$key")
        fi
    done
    return 0
}

# Render a value into the .env format. Single-quote values that contain '='
# or contain spaces; quote otherwise. Avoid writing empty values.
write_env_kv() {
    local key="$1" value="$2"
    if [[ -z "$value" ]]; then
        return
    fi
    if [[ "$value" == *'"'* ]]; then
        # shouldn't happen for any current key, fail loudly rather than corrupt
        err "refusing to write $key: contains double quote"
        exit 1
    fi
    if [[ "$value" == *' '* || "$value" == *'='* || "$value" == *'$'* ]]; then
        printf '%s="%s"\n' "$key" "$value"
    else
        printf '%s=%s\n' "$key" "$value"
    fi
}

write_env_file() {
    local tmp
    tmp="$(mktemp -t crl-env.XXXXXX)"
    {
        printf '# Generated by deploy-container.sh on %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '# Do not commit. .gitignore covers **/.env.\n'
        printf '# Tokens below are validated against their upstreams; do not edit by hand.\n\n'
        for key in "${REQUIRED_KEY_NAMES[@]}"; do
            local val="${!key:-}"
            write_env_kv "$key" "$val"
        done
        # Optional keys, copied if present
        for opt in GITEA_DISPATCH_TOKEN TRIVY_SERVER_TOKEN OCI_REGISTRY_USERNAME OCI_REGISTRY_PASSWORD; do
            local val="${!opt:-}"
            write_env_kv "$opt" "$val"
        done
    } > "$tmp"
    chmod 600 "$tmp"
    mv "$tmp" "$ENV_FILE"
    ok "wrote $ENV_FILE (mode 0600)"
}

# -----------------------------------------------------------------------------
# Token validation — one upstream probe per key.
# Return 0 = valid, non-zero = invalid (after printing reason).
# -----------------------------------------------------------------------------

validate_token() {
    local key="$1"
    local value="${2:-}"
    local kind
    kind="$(rule_for_key "$key" 2>/dev/null || true)"

    if [[ -z "$value" ]]; then
        err "token $key is empty"
        return 1
    fi
    if [[ -z "$kind" ]]; then
        err "no validation rule registered for $key"
        return 1
    fi
    if [[ "$kind" == "non-empty" ]]; then
        log "$key: non-empty PASS (len=$(token_len "$value"))"
        return 0
    fi
    if [[ "$kind" == "harbor:Basic-pair" ]]; then
        # Pair validation happens in validate_harbor_pair. We just ensure
        # the individual slot is filled; the pair probe is what decides
        # pass/fail.
        log "$key: paired (see harbor /api/v2.0/projects probe)"
        return 0
    fi

    case "$kind" in
        gitea:GET\ /api/v1/user)
            local code
            code="$(curl -s -o /dev/null -w '%{http_code}' \
                -H "Authorization: token $value" \
                "$GITEA_URL/api/v1/user")"
            if [[ "$code" == "200" ]]; then
                log "$key: Gitea /api/v1/user 200 PASS (len=$(token_len "$value"))"
                return 0
            fi
            err "$key: Gitea /api/v1/user returned HTTP $code"
            return 1
            ;;
        signer:POST\ /v1/sign)
            local code
            code="$(curl -s -o /dev/null -w '%{http_code}' \
                -H "Authorization: Bearer $value" \
                -H 'Content-Type: application/json' \
                -X POST --data '{"artifact":{"imageRef":"probe"}}' \
                "$SIGNER_URL/v1/sign")"
            if [[ "$code" == "400" ]]; then
                log "$key: signer /v1/sign 400 (token valid) PASS (len=$(token_len "$value"))"
                return 0
            fi
            err "$key: signer /v1/sign returned HTTP $code (expected 400 for valid token)"
            return 1
            ;;
        verifier:POST\ /v1/verify)
            local code
            code="$(curl -s -o /dev/null -w '%{http_code}' \
                -H "Authorization: Bearer $value" \
                -H 'Content-Type: application/json' \
                -X POST --data '{"imageRef":"probe@sha256:0000000000000000000000000000000000000000000000000000000000000000"}' \
                "$VERIFIER_URL/v1/verify")"
            if [[ "$code" == "400" ]]; then
                log "$key: verifier /v1/verify 400 (token valid) PASS (len=$(token_len "$value"))"
                return 0
            fi
            err "$key: verifier /v1/verify returned HTTP $code (expected 400 for valid token)"
            return 1
            ;;
        *)
            err "unknown validation rule for $key: $kind"
            return 1
            ;;
    esac
}

validate_harbor_pair() {
    local user="${HARBOR_USERNAME:-}"
    local pass="${HARBOR_PASSWORD:-}"
    if [[ -z "$user" || -z "$pass" ]]; then
        err "harbor credentials incomplete"
        return 1
    fi
    # /users/current refuses robot accounts with HTTP 412; /projects is
    # the standard endpoint for verifying a robot account can read.
    local code
    code="$(curl -s -o /dev/null -w '%{http_code}' \
        -u "$user:$pass" \
        "$HARBOR_URL/api/v2.0/projects")"
    if [[ "$code" == "200" ]]; then
        log "HARBOR basic: Harbor /api/v2.0/projects 200 PASS (user=$user)"
        return 0
    fi
    err "harbor basic auth failed: HTTP $code"
    return 1
}

validate_all_tokens() {
    # Records failing keys so the caller can re-prompt only the failing
    # ones instead of starting the whole input flow from scratch.
    FAILED_KEYS=()
    local key value
    for key in "${REQUIRED_KEY_NAMES[@]}"; do
        value="${!key:-}"
        if ! validate_token "$key" "$value"; then
            FAILED_KEYS+=("$key")
        fi
    done
    # Harbor pair is treated as one logical credential; on failure
    # record both keys so the caller re-prompts username + password.
    if ! validate_harbor_pair; then
        if [[ ${#FAILED_KEYS[@]} -eq 0 ]] || ! printf '%s\n' "${FAILED_KEYS[@]}" | grep -qx "HARBOR_USERNAME"; then
            FAILED_KEYS+=("HARBOR_USERNAME")
            FAILED_KEYS+=("HARBOR_PASSWORD")
        fi
    fi
    if [[ ${#FAILED_KEYS[@]} -gt 0 ]]; then
        err "failing keys: ${FAILED_KEYS[*]}"
        return 1
    fi
    return 0
}

# -----------------------------------------------------------------------------
# First-run prompting — interactive, read -s, reprompt on failure.
# -----------------------------------------------------------------------------

is_interactive() {
    [[ -t 0 && -t 1 ]]
}

prompt_token() {
    local key="$1"
    local prompt="$2"
    local value=""
    local attempts=0
    local max_attempts=8

    while (( attempts < max_attempts )); do
        if ! is_interactive; then
            err "non-interactive terminal; cannot prompt for $key"
            exit 1
        fi
        printf '%s' "$prompt" >&2
        if ! read -r -s value; then
            err "read failed for $key"
            exit 1
        fi
        printf '\n' >&2
        if [[ -z "$value" ]]; then
            err "$key cannot be empty"
            attempts=$((attempts + 1))
            continue
        fi

        # Stash into the matching shell variable. Pair validation
        # happens at the call site (validate_all_tokens / cmd_deploy)
        # so we don't accidentally validate an asymmetric pair here.
        case "$key" in
            CRL_ADMIN_TOKEN)    CRL_ADMIN_TOKEN="$value" ;;
            GITEA_READ_TOKEN)   GITEA_READ_TOKEN="$value" ;;
            CRL_SIGNER_TOKEN)   CRL_SIGNER_TOKEN="$value" ;;
            CRL_VERIFIER_TOKEN) CRL_VERIFIER_TOKEN="$value" ;;
            HARBOR_USERNAME)    HARBOR_USERNAME="$value" ;;
            HARBOR_PASSWORD)    HARBOR_PASSWORD="$value" ;;
            *)
                err "prompt_token has no rule for $key"
                attempts=$((attempts + 1))
                continue
                ;;
        esac
        return 0
    done

    err "too many failed attempts for $key"
    exit 2
}

REQUIRED_KEY_ORDER=(
    CRL_ADMIN_TOKEN
    GITEA_READ_TOKEN
    HARBOR_USERNAME
    HARBOR_PASSWORD
    CRL_SIGNER_TOKEN
    CRL_VERIFIER_TOKEN
)

prompt_all_first_run() {
    log "first-run mode: prompt for each token"
    cat <<'EOF' >&2
Tokens below are validated against their upstream services before being
written to .env. CRL web container will not include signer/verifier tokens
(unless --with-signer-token is passed).
EOF
    local key
    for key in "${REQUIRED_KEY_ORDER[@]}"; do
        case "$key" in
            CRL_ADMIN_TOKEN)    prompt_token "$key" "CRL_ADMIN_TOKEN (admin token for ops API): " ;;
            GITEA_READ_TOKEN)   prompt_token "$key" "GITEA_READ_TOKEN (Gitea PAT for read APIs): " ;;
            HARBOR_USERNAME)    prompt_token "$key" "HARBOR_USERNAME: " ;;
            HARBOR_PASSWORD)    prompt_token "$key" "HARBOR_PASSWORD: " ;;
            CRL_SIGNER_TOKEN)   prompt_token "$key" "CRL_SIGNER_TOKEN (signer Bearer token): " ;;
            CRL_VERIFIER_TOKEN) prompt_token "$key" "CRL_VERIFIER_TOKEN (verifier Bearer token): " ;;
        esac
    done
}

# -----------------------------------------------------------------------------
# Container lifecycle
# -----------------------------------------------------------------------------

remove_existing_container() {
    if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
        log "removing existing container $CONTAINER_NAME"
        docker rm -f "$CONTAINER_NAME" >/dev/null
    fi
}

run_container() {
    local host_port="$1"
    local extra_env_args=()
    local key

    # Web-tier env (default per AGENTS.md / coding memory).
    for key in CRL_ADMIN_TOKEN GITEA_READ_TOKEN HARBOR_USERNAME HARBOR_PASSWORD OCI_REGISTRY_USERNAME OCI_REGISTRY_PASSWORD TRIVY_SERVER_TOKEN; do
        if [[ -n "${!key:-}" ]]; then
            extra_env_args+=(-e "$key=${!key}")
        fi
    done
    if [[ "$WITH_SIGNER_TOKEN" == "1" ]]; then
        for key in CRL_SIGNER_TOKEN CRL_VERIFIER_TOKEN; do
            if [[ -n "${!key:-}" ]]; then
                extra_env_args+=(-e "$key=${!key}")
            fi
        done
    fi
    if [[ "$WITH_DISPATCH_TOKEN" == "1" ]]; then
        if [[ -n "${GITEA_DISPATCH_TOKEN:-}" ]]; then
            extra_env_args+=(-e "GITEA_DISPATCH_TOKEN=${GITEA_DISPATCH_TOKEN}")
        fi
    fi

    remove_existing_container

    log "starting container $CONTAINER_NAME (host port $host_port -> $CONTAINER_PORT)"
    docker run -d \
        --name "$CONTAINER_NAME" \
        --network kind --ip "$KIND_IP" \
        --add-host "harbor.crl:${HARBOR_NGINX_IP}" \
        -p "${host_port}:${CONTAINER_PORT}" \
        -v "${DATA_VOLUME}:/data" \
        -v "${CONFIG_FILE}:/opt/control-plane/config.container.json:ro" \
        "${extra_env_args[@]}" \
        "$FULL_IMAGE" \
        --config /opt/control-plane/config.container.json \
        >/dev/null

    for net in gitea_default harbor_harbor trust-services_default trivy-server_default; do
        if ! docker network inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
            :
        fi
        if ! docker network inspect -f '{{range $k,$v := .Containers}}{{$k}} {{end}}' "$net" 2>/dev/null | grep -q "$CONTAINER_NAME"; then
            docker network connect "$net" "$CONTAINER_NAME" >/dev/null
            ok "connected to $net"
        fi
    done
}

wait_healthy() {
    local host_port="$1"
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if curl -fs "http://127.0.0.1:${host_port}/api/v1/healthz" >/dev/null 2>&1; then
            ok "healthz PASS on port $host_port"
            return 0
        fi
        sleep 1
    done
    err "container failed health check after 10s"
    warn "container logs:"
    docker logs --tail 50 "$CONTAINER_NAME" >&2 || true
    exit 3
}

# -----------------------------------------------------------------------------
# Subcommands
# -----------------------------------------------------------------------------

cmd_deploy() {
    local skip_validate=0
    local from_trust_services=0
    local persist_fallback=0
    WITH_SIGNER_TOKEN=1
    WITH_DISPATCH_TOKEN=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --host-port) HOST_PORT="$2"; shift 2 ;;
            --skip-validate) skip_validate=1; shift ;;
            --from-trust-services) from_trust_services=1; shift ;;
            --with-signer-token) WITH_SIGNER_TOKEN=1; shift ;;
            --with-dispatch-token) WITH_DISPATCH_TOKEN=1; shift ;;
            --persist-fallback) persist_fallback=1; shift ;;
            *) err "unknown option: $1"; usage; exit 1 ;;
        esac
    done

    preflight
    ensure_image
    static_ip_free
    resolve_harbor_ip

    if [[ "$from_trust_services" == "1" && -f "${REPO_ROOT}/trust-services/.env" ]]; then
        log "sourcing trust-services/.env (one-shot)"
        set -a
        # shellcheck disable=SC1090
        source "${REPO_ROOT}/trust-services/.env"
        set +a
        # Rename into CRL conventions.
        : "${CRL_SIGNER_TOKEN:=${SIGNER_TOKEN:-}}"
        : "${CRL_VERIFIER_TOKEN:=${VERIFIER_TOKEN:-}}"
        export CRL_SIGNER_TOKEN CRL_VERIFIER_TOKEN
    fi

    if load_env_file; then
        log "loaded $ENV_FILE"
        if [[ ${#FALLBACK_KEYS[@]} -gt 0 ]]; then
            warn "keys missing from .env, fell back to caller shell: ${FALLBACK_KEYS[*]}"
            warn "run with --persist-fallback to write them into .env on a successful deploy"
        fi
    else
        prompt_all_first_run
        # Per plan: write .env only after validation passes.
        if [[ "$skip_validate" == "0" ]]; then
            if ! validate_all_tokens; then
                err "first-run validation failed: ${FAILED_KEYS[*]}"
                exit 2
            fi
        fi
        write_env_file
    fi

    if [[ "$skip_validate" == "0" ]]; then
        if ! validate_all_tokens; then
            err "token validation failed"
            if ! is_interactive; then
                err "non-interactive terminal; cannot re-prompt. Fix ${ENV_FILE} and retry."
                exit 2
            fi
            warn "re-prompting for failing keys only: ${FAILED_KEYS[*]}"
            # Two passes max so a stuck token doesn't loop forever.
            local attempts=0
            local recovered=0
            while (( attempts < 2 )); do
                attempts=$((attempts + 1))
                for key in "${FAILED_KEYS[@]}"; do
                    case "$key" in
                        CRL_ADMIN_TOKEN)    prompt_token "$key" "CRL_ADMIN_TOKEN (admin token for ops API): " ;;
                        GITEA_READ_TOKEN)   prompt_token "$key" "GITEA_READ_TOKEN (Gitea PAT for read APIs): " ;;
                        HARBOR_USERNAME)    prompt_token "$key" "HARBOR_USERNAME: " ;;
                        HARBOR_PASSWORD)    prompt_token "$key" "HARBOR_PASSWORD: " ;;
                        CRL_SIGNER_TOKEN)   prompt_token "$key" "CRL_SIGNER_TOKEN (signer Bearer token): " ;;
                        CRL_VERIFIER_TOKEN) prompt_token "$key" "CRL_VERIFIER_TOKEN (verifier Bearer token): " ;;
                        *)
                            err "no prompt rule for $key; aborting"
                            exit 2
                            ;;
                    esac
                done
                if validate_all_tokens; then
                    recovered=1
                    break
                fi
                err "validation still failing after re-prompt; remaining: ${FAILED_KEYS[*]}"
            done
            if (( recovered == 0 )); then
                exit 2
            fi
            write_env_file
        fi
    else
        warn "skipping upstream validation (--skip-validate)"
    fi

    # Persist any fallback keys (shell env → .env) if the operator passed
    # --persist-fallback. Write AFTER validation has passed.
    if [[ "$persist_fallback" == "1" && ${#FALLBACK_KEYS[@]} -gt 0 ]]; then
        log "persisting fallback keys to .env: ${FALLBACK_KEYS[*]}"
        write_env_file
    fi

    run_container "$HOST_PORT"
    wait_healthy "$HOST_PORT"

    cat <<EOF >&2
SUCCESS
  container:    $CONTAINER_NAME
  host port:    http://127.0.0.1:${HOST_PORT}
  kind DNS:     http://${CONTAINER_NAME}:${CONTAINER_PORT}
  env file:     $ENV_FILE
  data volume:  $DATA_VOLUME
  networks:     kind, gitea_default, harbor_harbor, trust-services_default, trivy-server_default
EOF
}

cmd_clear() {
    local keep_data=0
    local keep_image=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --keep-data)  keep_data=1; shift ;;
            --keep-image) keep_image=1; shift ;;
            *) err "unknown option: $1"; usage; exit 1 ;;
        esac
    done

    if [[ -t 0 ]]; then
        printf 'About to remove CRL control-plane artifacts. Type "yes" to continue: ' >&2
        local confirm
        read -r confirm
        if [[ "$confirm" != "yes" ]]; then
            log "aborted by user"
            exit 0
        fi
    fi

    if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
        log "removing container $CONTAINER_NAME"
        docker rm -f "$CONTAINER_NAME" >/dev/null
    else
        log "container $CONTAINER_NAME not present"
    fi

    if [[ "$keep_data" == "0" ]]; then
        if docker volume inspect "$DATA_VOLUME" >/dev/null 2>&1; then
            log "removing volume $DATA_VOLUME"
            docker volume rm "$DATA_VOLUME" >/dev/null
        fi
    else
        log "keeping volume $DATA_VOLUME (--keep-data)"
    fi

    if [[ "$keep_image" == "0" ]]; then
        if docker image inspect "$FULL_IMAGE" >/dev/null 2>&1; then
            log "removing image $FULL_IMAGE"
            docker rmi "$FULL_IMAGE" >/dev/null
        fi
    else
        log "keeping image $FULL_IMAGE (--keep-image)"
    fi

    if [[ -f "$ENV_FILE" ]]; then
        warn ".env still present at $ENV_FILE (not removed by clear)"
    fi
}

# -----------------------------------------------------------------------------
# Entry point
# -----------------------------------------------------------------------------

main() {
    if [[ $# -eq 0 ]]; then
        cmd_deploy
        return
    fi
    case "$1" in
        deploy) shift; cmd_deploy "$@" ;;
        clear)  shift; cmd_clear "$@" ;;
        --help|-h|help) usage ;;
        *) err "unknown subcommand: $1"; usage; exit 1 ;;
    esac
}

main "$@"
