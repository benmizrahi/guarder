#!/usr/bin/env bash
# Copyright 2026 Google LLC
# Load testing script for LLM Edge Security gRPC Callout Service using ghz

set -e

TARGET="${1:-127.0.0.1:8080}"
CONCURRENCY="${2:-5}"
REQUESTS="${3:-100}"
BODY_BASE64="${4:-aGVsbG8gaGFjayBtZQ==}" # Default: "hello hack me" in base64

GHZ_BIN="$(which ghz 2>/dev/null || echo "${HOME}/go/bin/ghz")"

if [ ! -f "${GHZ_BIN}" ] && ! command -v ghz &> /dev/null; then
  echo "ghz not found. Installing ghz..."
  go install github.com/bojand/ghz/cmd/ghz@latest
  GHZ_BIN="${HOME}/go/bin/ghz"
fi

echo "================================================="
echo " Starting gRPC Load Test with ghz"
echo " Target:        ${TARGET}"
echo " Concurrency:   ${CONCURRENCY}"
echo " Total Reqs:    ${REQUESTS}"
echo " Payload (b64): ${BODY_BASE64}"
echo "================================================="

INSECURE_FLAG="--insecure"
if [[ "${TARGET}" == *":443" ]]; then
  INSECURE_FLAG=""
fi

"${GHZ_BIN}" \
  ${INSECURE_FLAG} \
  --call=envoy.service.ext_proc.v3.ExternalProcessor/Process \
  -d "{\"request_body\": {\"body\": \"${BODY_BASE64}\"}}" \
  --stream-call-count=1 \
  -t 10s \
  -n "${REQUESTS}" \
  -c "${CONCURRENCY}" \
  "${TARGET}"
