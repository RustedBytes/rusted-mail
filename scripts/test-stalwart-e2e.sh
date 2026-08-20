#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_file="$repo_root/tests/e2e/stalwart/compose.yaml"

export STALWART_ADMIN_USER="${STALWART_ADMIN_USER:-admin}"
export STALWART_ADMIN_PASSWORD="${STALWART_ADMIN_PASSWORD:-rusted-mail-admin}"
export STALWART_DOMAIN="${STALWART_DOMAIN:-rusted-mail.test}"
export STALWART_ACCOUNT="${STALWART_ACCOUNT:-e2e}"
export STALWART_ACCOUNT_PASSWORD="${STALWART_ACCOUNT_PASSWORD:-rusted-mail-password}"
export STALWART_SMTP_PORT="${STALWART_SMTP_PORT:-12465}"
export STALWART_IMAP_PORT="${STALWART_IMAP_PORT:-1993}"
export STALWART_POP3_PORT="${STALWART_POP3_PORT:-1995}"
export STALWART_HTTPS_PORT="${STALWART_HTTPS_PORT:-14443}"
export STALWART_ADMIN_PORT="${STALWART_ADMIN_PORT:-18080}"
export STALWART_HOST="${STALWART_HOST:-localhost}"

compose() {
  docker compose --file "$compose_file" "$@"
}

stalwart_cli() {
  compose --profile tools run --rm cli "$@"
}

show_logs() {
  compose logs --no-color stalwart || true
}

cleanup() {
  if [[ "${KEEP_STALWART:-0}" != "1" ]]; then
    compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

compose down --volumes --remove-orphans >/dev/null 2>&1 || true
compose up --detach stalwart

ready=0
for _ in {1..90}; do
  if curl --fail --silent --show-error \
    "http://127.0.0.1:${STALWART_ADMIN_PORT}/healthz/live" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != "1" ]]; then
  show_logs
  echo "Stalwart bootstrap API did not become ready" >&2
  exit 1
fi

stalwart_cli update Bootstrap \
  --field "serverHostname=${STALWART_HOST}" \
  --field "defaultDomain=${STALWART_DOMAIN}" \
  --field requestTlsCertificate=false \
  --field generateDkimKeys=false

# The bootstrap update writes the durable configuration. Recreating the
# container makes the transition to the normal mail-server listeners explicit.
compose up --detach --force-recreate stalwart

ready=0
for _ in {1..90}; do
  if curl --fail --silent --show-error --insecure \
    "https://127.0.0.1:${STALWART_HTTPS_PORT}/healthz/live" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != "1" ]]; then
  show_logs
  echo "Stalwart mail services did not become ready" >&2
  exit 1
fi

domain_json="$(stalwart_cli query Domain \
  --where "name=${STALWART_DOMAIN}" --fields id,name --json)"
domain_id="$(printf '%s\n' "$domain_json" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -n 1)"
if [[ -z "$domain_id" ]]; then
  show_logs
  echo "Could not resolve the bootstrapped Stalwart domain id" >&2
  exit 1
fi

stalwart_cli create Account/User \
  --field "name=${STALWART_ACCOUNT}" \
  --field "domainId=${domain_id}" \
  --field "credentials={\"0\":{\"@type\":\"Password\",\"secret\":\"${STALWART_ACCOUNT_PASSWORD}\"}}"

export STALWART_EMAIL="${STALWART_ACCOUNT}@${STALWART_DOMAIN}"
export STALWART_CA_DER_BASE64="$(
  openssl s_client \
    -connect "127.0.0.1:${STALWART_HTTPS_PORT}" \
    -servername "$STALWART_HOST" -showcerts </dev/null 2>/dev/null |
    openssl x509 -outform DER |
    openssl base64 -A
)"
if [[ -z "$STALWART_CA_DER_BASE64" ]]; then
  show_logs
  echo "Could not extract Stalwart's test TLS certificate" >&2
  exit 1
fi

cd "$repo_root"
cargo test --locked -p rusted-mail --features stalwart-e2e \
  stalwart_e2e_all_protocols -- --ignored --nocapture
