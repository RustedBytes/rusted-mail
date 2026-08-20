#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_file="$repo_root/tests/e2e/inbucket/compose.yaml"

cleanup() {
  docker compose -f "$compose_file" down --volumes
}
trap cleanup EXIT

cd "$repo_root"
docker compose -f "$compose_file" up --detach --wait

export INBUCKET_SMTP_HOST="${INBUCKET_SMTP_HOST:-127.0.0.1}"
export INBUCKET_SMTP_PORT="${INBUCKET_SMTP_PORT:-12500}"
export INBUCKET_POP3_HOST="${INBUCKET_POP3_HOST:-127.0.0.1}"
export INBUCKET_POP3_PORT="${INBUCKET_POP3_PORT:-11100}"
export INBUCKET_HTTP_URL="${INBUCKET_HTTP_URL:-http://127.0.0.1:${INBUCKET_HTTP_PORT:-19000}}"

cargo test --locked -p rusted-mail --features inbucket-e2e \
  inbucket_e2e_smtp_delivery_pop3_retrieval_and_rejection -- --ignored --nocapture
