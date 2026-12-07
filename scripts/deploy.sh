#!/usr/bin/env bash
#
# VaultShield — reproducible deployment entry point.
#
# This is the single, committed way to build and run the service, and it is
# what replaces the ad-hoc verification harnesses (which were one-off probes
# and were never part of the repository).
#
# It supports two backends:
#   ./scripts/deploy.sh                  # Docker (preferred for production)
#   ./scripts/deploy.sh --local          # local JVM via Maven (no Docker)
#
# Environment (optional):
#   VAULTSHIELD_PORT   port for the HTTP service (default 8090)
#   VAULTSHIELD_FILE   path to the vault data file (default ~/.vaultshield/vault.json)
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${VAULTSHIELD_PORT:-8090}"
VAULT_FILE="${VAULTSHIELD_FILE:-$HOME/.vaultshield/vault.json}"

if [[ "${1:-}" == "--local" ]]; then
  echo ">> Local JVM deployment on port ${PORT}"
  echo ">> Vault data: ${VAULT_FILE}"
  cd "${ROOT}/spring"
  exec mvn spring-boot:run \
    -Dspring-boot.run.arguments="--server.port=${PORT} --vaultshield.file=${VAULT_FILE}"
fi

echo ">> Docker deployment on port ${PORT}"
cd "${ROOT}/spring"
docker build -t vaultshield .
exec docker run --rm -p "${PORT}:8090" \
  -v vaultshield-data:/root/.vaultshield \
  -e VAULTSHIELD_FILE=/root/.vaultshield/vault.json \
  vaultshield
