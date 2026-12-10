#!/usr/bin/env bash
# Hawk AI's installer image (infra/Dockerfile.installer): installs or updates Hawk AI on a machine that has only a
# container engine, such as Podman on macOS or Windows (its Linux machine runs the containers), with nothing to download
# but this image. It runs this release's deploy/install.sh against the engine it is given:
#
#   podman machine set --rootful          (once; then podman machine start)
#   podman run --rm -it --pull=always --security-opt label=disable -v /run/podman/podman.sock:/var/run/docker.sock -v hawk-ai:/hawk ghcr.io/cxsmtp/hk-installer
#
# /hawk is where everything is kept: the settings (install/deploy/.env), the secrets and the data folder. The engine
# sees that volume at its own path; this container links that path to /hawk, so the paths install.sh writes into the
# settings are the engine's, and the containers it starts find their files. Running it again with a newer image
# updates Hawk AI to that image's version; settings, secrets and data are kept.
#
# Environment: HAWK_HOST (default localhost), GHCR_USER and GHCR_TOKEN when the images are private (a token that can
# read packages), HAWK_HTTP_PORT (the plain-http port, default 3080 so it never needs port 80 on a laptop).
set -euo pipefail

say() { printf '%s\n' "$*"; }
fail() { printf '! %s\n' "$*" >&2; exit 1; }

[ -S /var/run/docker.sock ] || fail "Give this container the engine's socket. Podman: SOCK=\$(podman info --format '{{.Host.RemoteSocket.Path}}' | sed 's|^unix://||') then run this with --security-opt label=disable -v \"\$SOCK:/var/run/docker.sock\". Docker: -v /var/run/docker.sock:/var/run/docker.sock."
docker info >/dev/null 2>&1 || fail "The container engine does not answer on /var/run/docker.sock. Podman: 'podman machine set --rootful', then 'podman machine start', then run this again."
[ -d /hawk ] || fail "Give this container a volume for Hawk AI's files: -v hawk-ai:/hawk"

# Where the engine itself keeps /hawk: this container's mount of /hawk, as the engine reports it.
self="$(hostname)"
host_path="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/hawk"}}{{.Source}}{{end}}{{end}}' "$self" 2>/dev/null || true)"
[ -n "$host_path" ] || fail "Could not find where the engine keeps /hawk. Run this with -v hawk-ai:/hawk."
case "$host_path" in
  /*) ;;
  *) fail "The engine reports /hawk at '$host_path', which is not a path on its machine." ;;
esac
if [ "$host_path" != /hawk ]; then
  mkdir -p "$(dirname "$host_path")"
  if [ ! -e "$host_path" ]; then ln -s /hawk "$host_path"; fi
  [ "$(cd "$host_path" && pwd -P)" = /hawk ] || fail "$host_path exists in this container and is not /hawk."
fi

install_dir="$host_path/install"
deploy="$install_dir/deploy"
env_file="$deploy/.env"
mkdir -p "$deploy"
# This release's installer and compose file, every time (that is how a newer image updates); deploy/.env is kept.
cp /app/deploy/compose.yaml /app/deploy/install.sh /app/deploy/postgres-hba.conf /app/deploy/.env.example "$deploy/"
cp /app/VERSION "$install_dir/VERSION"
chmod 0755 "$deploy/install.sh"
version="$(tr -d ' \r\n' < /app/VERSION)"

set_setting() {
  local tmp
  tmp="$(mktemp "$env_file.XXXXXX")"
  awk -v k="$1" -v v="$2" 'index($0, k "=") == 1 { if (!done) print k "=" v; done = 1; next } { print } END { if (!done) print k "=" v }' "$env_file" > "$tmp"
  cat "$tmp" > "$env_file"
  rm -f "$tmp"
}

if [ ! -f "$env_file" ]; then
  sed "s|^HAWK_DATA_DIR=.*|HAWK_DATA_DIR=$host_path/data|" "$deploy/.env.example" > "$env_file"
  chmod 0600 "$env_file"
  # Updates come from running this image again: the updater (which needs the engine's socket at a fixed path on the
  # engine's machine) stays off.
  set_setting HAWK_UPDATER off
  set_setting HTTP_REDIRECT_PORT "${HAWK_HTTP_PORT:-3080}"
  say "Settings written to $env_file (in the volume)."
fi
# Settings → Updates shows how to update an installation made by this image: run it again on the same volume.
set_setting HAWK_INSTALLED_WITH installer
volume_name="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/hawk"}}{{.Name}}{{end}}{{end}}' "$self" 2>/dev/null || true)"
if [ -n "$volume_name" ]; then set_setting HAWK_INSTALLER_VOLUME "$volume_name"; fi
# The version this image installs: a first install or an update to it.
set_setting HAWK_RELEASE "${HAWK_RELEASE:-$version}"

if [ -n "${GHCR_TOKEN:-}" ]; then
  printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "${GHCR_USER:-hawk}" --password-stdin >/dev/null \
    || fail "ghcr.io refused GHCR_USER/GHCR_TOKEN (the token must be able to read packages)."
fi

export HAWK_HOST="${HAWK_HOST:-localhost}"
say "Installing Hawk AI $version..."
exec bash "$deploy/install.sh"
