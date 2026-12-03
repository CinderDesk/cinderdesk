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
AUTH_HEADER=""

# 1. Try Docker Hub v2 PAT auth endpoint first
AUTH_RESP="$(curl -sS -w '\n%{http_code}' -X POST \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg id "${DOCKERHUB_USERNAME}" --arg sec "${DOCKERHUB_TOKEN}" '{identifier: $id, secret: $sec}')" \
  https://hub.docker.com/v2/auth/token)"
AUTH_CODE="$(printf '%s\n' "${AUTH_RESP}" | tail -n1)"
AUTH_BODY="$(printf '%s\n' "${AUTH_RESP}" | sed '$d')"

if [ "${AUTH_CODE}" = "200" ]; then
  ACCESS_TOKEN="$(printf '%s' "${AUTH_BODY}" | jq -r '.access_token // empty')"
  if [ -n "${ACCESS_TOKEN}" ]; then
    AUTH_HEADER="Authorization: Bearer ${ACCESS_TOKEN}"
  fi
fi

# 2. Fallback to legacy /v2/users/login/ endpoint if /v2/auth/token did not yield a token
if [ -z "${AUTH_HEADER}" ]; then
  LOGIN_RESP="$(curl -sS -w '\n%{http_code}' -X POST \
    -H "Content-Type: application/json" \
    -d "$(jq -nc --arg u "${DOCKERHUB_USERNAME}" --arg p "${DOCKERHUB_TOKEN}" '{username: $u, password: $p}')" \
    https://hub.docker.com/v2/users/login/)"
  LOGIN_CODE="$(printf '%s\n' "${LOGIN_RESP}" | tail -n1)"
  LOGIN_BODY="$(printf '%s\n' "${LOGIN_RESP}" | sed '$d')"
  if [ "${LOGIN_CODE}" != "200" ]; then
    echo "ERROR: Docker Hub authentication failed (/v2/auth/token=${AUTH_CODE}, /v2/users/login=${LOGIN_CODE})." >&2
    exit 1
  fi
  JWT_TOKEN="$(printf '%s' "${LOGIN_BODY}" | jq -r '.token // empty')"
  if [ -z "${JWT_TOKEN}" ]; then
    echo "ERROR: Docker Hub login succeeded but returned no token." >&2
    exit 1
  fi
  AUTH_HEADER="Authorization: JWT ${JWT_TOKEN}"
fi

PAYLOAD="$(jq -Rs --arg desc "${SHORT_DESC}" '{description: $desc, full_description: .}' "${README_PATH}")"

PATCH_RESP="$(curl -sS -w '\n%{http_code}' -X PATCH \
  -H "${AUTH_HEADER}" \
  -H "Content-Type: application/json" \
  -d "${PAYLOAD}" \
  "https://hub.docker.com/v2/repositories/${DH_USER}/${REPO_NAME}/")"
PATCH_CODE="$(printf '%s\n' "${PATCH_RESP}" | tail -n1)"
PATCH_BODY="$(printf '%s\n' "${PATCH_RESP}" | sed '$d')"

if [ "${PATCH_CODE}" != "200" ]; then
  echo "ERROR: Failed to update Docker Hub overview for ${DH_USER}/${REPO_NAME} (HTTP ${PATCH_CODE}):" >&2
  printf '%s\n' "${PATCH_BODY}" >&2
  exit 1
fi

echo "Updated Docker Hub overview for ${DH_USER}/${REPO_NAME} (${BYTE_LEN} bytes, short_desc=${SHORT_LEN} chars)."
