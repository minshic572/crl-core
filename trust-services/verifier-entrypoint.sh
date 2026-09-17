#!/usr/bin/env bash

set -euo pipefail

if test -n "${HARBOR_USERNAME:-}" && test -n "${HARBOR_PASSWORD:-}"; then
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
fi

exec python3 /service/verifier_service.py
