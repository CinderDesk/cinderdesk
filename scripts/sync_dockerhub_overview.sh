#!/usr/bin/env bash
set -euo pipefail

: "${DOCKERHUB_USERNAME:?DOCKERHUB_USERNAME is required}"
: "${DOCKERHUB_TOKEN:?DOCKERHUB_TOKEN is required}"

README_PATH="${1:-deploy/DOCKERHUB.md}"
REPO_NAME="${DOCKERHUB_REPO:-cinderdesk}"
SHORT_DESC="${DOCKERHUB_SHORT_DESCRIPTION:-Pure-Rust single-binary RustDesk server (hbbs+hbbr), built-in STUN & WebCodecs/WebRTC WebClient.}"

if [ ! -f "${README_PATH}" ]; then
  echo "ERROR: Docker Hub overview file not found: ${README_PATH}" >&2
  exit 1
fi

BYTE_LEN="$(wc -c < "${README_PATH}" | tr -d ' ')"
if [ "${BYTE_LEN}" -gt 25000 ]; then
  echo "ERROR: ${README_PATH} is ${BYTE_LEN} bytes (Docker Hub limit is 25000 bytes)." >&2
  exit 1
fi

SHORT_LEN="${#SHORT_DESC}"
if [ "${SHORT_LEN}" -gt 100 ]; then
  echo "ERROR: Short description is ${SHORT_LEN} chars (Docker Hub limit is 100 chars)." >&2
  exit 1
fi

DH_USER="$(printf '%s' "${DOCKERHUB_USERNAME}" | tr '[:upper:]' '[:lower:]')"
PAYLOAD="$(jq -Rs --arg desc "${SHORT_DESC}" '{description: $desc, full_description: .}' "${README_PATH}")"

try_patch() {
  local label="$1"
  local auth_header="$2"
  local url="$3"
  local resp code body
  resp="$(curl -sS -w '\n%{http_code}' -X PATCH \
    -H "${auth_header}" \
    -H "Content-Type: application/json" \
    -d "${PAYLOAD}" \
    "${url}")"
  code="$(printf '%s\n' "${resp}" | tail -n1)"
  body="$(printf '%s\n' "${resp}" | sed '$d')"
  if [ "${code}" = "200" ]; then
    echo "Updated Docker Hub overview via ${label} (${BYTE_LEN} bytes, short_desc=${SHORT_LEN} chars)."
    return 0
  fi
  echo "Attempt [${label}] returned HTTP ${code}: ${body}" >&2
  return 1
}

# Attempt 1: Classic /v2/users/login/ (JWT) -> /v2/repositories/{ns}/{repo}/
LOGIN_RESP="$(curl -sS -w '\n%{http_code}' -X POST \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg u "${DOCKERHUB_USERNAME}" --arg p "${DOCKERHUB_TOKEN}" '{username: $u, password: $p}')" \
  https://hub.docker.com/v2/users/login/)"
LOGIN_CODE="$(printf '%s\n' "${LOGIN_RESP}" | tail -n1)"
LOGIN_BODY="$(printf '%s\n' "${LOGIN_RESP}" | sed '$d')"
if [ "${LOGIN_CODE}" = "200" ]; then
  JWT_TOKEN="$(printf '%s' "${LOGIN_BODY}" | jq -r '.token // empty')"
  if [ -n "${JWT_TOKEN}" ]; then
    if try_patch "jwt:/v2/repositories" "Authorization: JWT ${JWT_TOKEN}" "https://hub.docker.com/v2/repositories/${DH_USER}/${REPO_NAME}/"; then
      exit 0
    fi
  fi
else
  echo "Auth [/v2/users/login/] returned HTTP ${LOGIN_CODE}" >&2
fi

# Attempt 2: Modern /v2/auth/token (Bearer) -> /v2/namespaces/{ns}/repositories/{repo}
AUTH_RESP="$(curl -sS -w '\n%{http_code}' -X POST \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg id "${DOCKERHUB_USERNAME}" --arg sec "${DOCKERHUB_TOKEN}" '{identifier: $id, secret: $sec}')" \
  https://hub.docker.com/v2/auth/token)"
AUTH_CODE="$(printf '%s\n' "${AUTH_RESP}" | tail -n1)"
AUTH_BODY="$(printf '%s\n' "${AUTH_RESP}" | sed '$d')"
if [ "${AUTH_CODE}" = "200" ]; then
  ACCESS_TOKEN="$(printf '%s' "${AUTH_BODY}" | jq -r '.access_token // empty')"
  if [ -n "${ACCESS_TOKEN}" ]; then
    if try_patch "bearer:/v2/namespaces" "Authorization: Bearer ${ACCESS_TOKEN}" "https://hub.docker.com/v2/namespaces/${DH_USER}/repositories/${REPO_NAME}"; then
      exit 0
    fi
    if try_patch "bearer:/v2/repositories" "Authorization: Bearer ${ACCESS_TOKEN}" "https://hub.docker.com/v2/repositories/${DH_USER}/${REPO_NAME}/"; then
      exit 0
    fi
  fi
else
  echo "Auth [/v2/auth/token] returned HTTP ${AUTH_CODE}" >&2
fi

echo "ERROR: All Docker Hub overview update attempts failed. If HTTP 403 'insufficient scope' was returned, regenerate DOCKERHUB_TOKEN with 'Read, Write, Delete' scope." >&2
exit 1
