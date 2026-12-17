#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

# The stack's settings, PostgreSQL's password included (POSTGRES_PASSWORD), come from the repository's .env
# (copied from .env.example); infra/podman-compose.yml has no default password.
if [[ ! -f .env ]]; then
  echo "Missing .env: copy .env.example to .env and set POSTGRES_PASSWORD (and DATABASE_URL to match)." >&2
  exit 1
fi
podman compose --env-file .env -f infra/podman-compose.yml up --build
