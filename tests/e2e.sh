#!/usr/bin/env bash
# From an empty machine to a person who queries PostgreSQL with a FerrisKey token.
# Needs docker.
set -euo pipefail
cd "$(dirname "$0")"

compose() { docker compose --progress quiet "$@"; }
trap 'compose --profile test down --volumes' EXIT

compose build postgres
compose run --rm client
logs=$(compose logs --no-log-prefix postgres)
if grep -q 'eyJ' <<<"$logs"; then
  echo "FAIL a token is in the log"
  exit 1
fi
echo "ok   no token is in the log"
[[ $logs == *"refused a connection"*"has no access as"* ]] || { echo "FAIL the log says who was refused"; exit 1; }
echo "ok   the log says who was refused"
