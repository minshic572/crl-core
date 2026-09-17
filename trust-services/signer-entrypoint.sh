#!/usr/bin/env bash

set -euo pipefail

test -n "${HARBOR_USERNAME:-}"
test -n "${HARBOR_PASSWORD:-}"

install -d -m 0700 "${DOCKER_CONFIG}"

registry_auth="$(
  printf '%s:%s' "${HARBOR_USERNAME}" "${HARBOR_PASSWORD}" |
    base64 |
    tr -d '\n'
)"

umask 077
printf '{"auths":{"%s":{"auth":"%s"}}}\n' \
  "${HARBOR_REGISTRY}" \
  "${registry_auth}" \
  >"${DOCKER_CONFIG}/config.json"

unset HARBOR_PASSWORD registry_auth

exec python3 /service/signer_service.py
