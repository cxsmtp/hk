#!/usr/bin/env bash
# Build Hawk AI's one-container image (infra/Dockerfile.appliance) from this checkout:
#
#   infra/scripts/build-appliance.sh [tag]          (default tag: hawk-appliance:local)
#
# It builds the api, web and proxy images from their own Dockerfiles (hawk-api:local, hawk-web:local,
# hawk-proxy:local, as deploy/compose.yaml names them), then the appliance from them. HAWK_BUILD_CA_FILE: a company
# proxy's CA certificate for the builds (as deploy/install.sh). HAWK_COMMIT / HAWK_REPOSITORY go into the file lists.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tag="${1:-hawk-appliance:local}"
args=(--build-arg "HAWK_COMMIT=${HAWK_COMMIT:-}" --build-arg "HAWK_REPOSITORY=${HAWK_REPOSITORY:-}")
if [ -n "${HAWK_BUILD_CA_FILE:-}" ]; then
  args+=(--secret "id=ca,src=$HAWK_BUILD_CA_FILE")
fi

for part in api web proxy; do
  echo "== hawk-$part:local (infra/Dockerfile.$part)"
  docker build -f "infra/Dockerfile.$part" --target runtime "${args[@]}" -t "hawk-$part:local" .
done
echo "== $tag (infra/Dockerfile.appliance)"
docker build -f infra/Dockerfile.appliance --target runtime "${args[@]}" \
  --build-context hawk-api=docker-image://hawk-api:local \
  --build-context hawk-web=docker-image://hawk-web:local \
  --build-context hawk-proxy=docker-image://hawk-proxy:local \
  -t "$tag" .
docker image ls "$tag"
