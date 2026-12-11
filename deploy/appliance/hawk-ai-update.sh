#!/usr/bin/env bash
# Hawk AI, one container, Podman: update (or roll back) in one go, on macOS or Linux.
#
#   bash hawk-ai-update.sh            # the newest version
#   bash hawk-ai-update.sh 0.3.54     # a given version (also to go back)
#
# It keeps the volume (database, settings, keys and backups) and the ports the container already uses, and gives the
# new container Podman's socket, so from then on Hawk AI updates itself (Settings → Updates: auto-update and Update
# now). Names: HAWK_CONTAINER (hawk-ai), HAWK_VOLUME (hawk-ai), HAWK_IMAGE (ghcr.io/cxsmtp/hk-appliance).
set -euo pipefail

TAG="${1:-latest}"
NAME="${HAWK_CONTAINER:-hawk-ai}"
VOLUME="${HAWK_VOLUME:-hawk-ai}"
IMAGE="${HAWK_IMAGE:-ghcr.io/cxsmtp/hk-appliance}"
HTTPS_PORT="${HAWK_HTTPS_PORT:-}"
HTTP_PORT="${HAWK_HTTP_PORT:-}"

say() { printf '\n==> %s\n' "$*"; }
fail() { printf '\nHawk AI update stopped: %s\n' "$*" >&2; exit 1; }

case "$TAG" in latest | stable | [0-9]*.[0-9]*.[0-9]*) ;; *) fail "\"$TAG\" is not a version (like 0.3.54), latest or stable." ;; esac
command -v podman >/dev/null 2>&1 || fail "podman is not installed (macOS: brew install podman; Linux: your package manager)."

# 1. Podman's engine, and the socket the container updates itself through.
if [ "$(uname -s)" = "Darwin" ]; then
  say "Starting Podman's machine (macOS)"
  podman machine start >/dev/null 2>&1 || true
  podman info >/dev/null 2>&1 || fail "Podman's machine is not running: run 'podman machine init' once, then this script again."
  SOCKET="$(podman info --format '{{.Host.RemoteSocket.Path}}' | sed 's|^unix://||')"
elif [ "$(id -u)" = "0" ]; then
  systemctl enable --now podman.socket >/dev/null 2>&1 || true
  SOCKET="/run/podman/podman.sock"
else
  systemctl --user enable --now podman.socket >/dev/null 2>&1 || true
  loginctl enable-linger "$USER" >/dev/null 2>&1 || true
  SOCKET="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/podman/podman.sock"
fi
[ -n "$SOCKET" ] || fail "Podman did not say where its socket is."

# 2. The ports the container uses now (else 443 and 80).
if podman container exists "$NAME" 2>/dev/null; then
  RUNNING="$(podman inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$NAME" 2>/dev/null || true)"
  [ -n "$HTTPS_PORT" ] || HTTPS_PORT="$(podman port "$NAME" 8443/tcp 2>/dev/null | head -1 | sed 's/.*://')"
  [ -n "$HTTP_PORT" ] || HTTP_PORT="$(podman port "$NAME" 8080/tcp 2>/dev/null | head -1 | sed 's/.*://')"
  say "Running now: ${RUNNING:-unknown version} ($NAME)"
else
  say "No container called $NAME yet: installing"
fi
HTTPS_PORT="${HTTPS_PORT:-443}"
HTTP_PORT="${HTTP_PORT:-80}"

# 3. The new image first: if the download fails, nothing has been stopped.
say "Downloading $IMAGE:$TAG"
podman pull "$IMAGE:$TAG" || fail "could not download $IMAGE:$TAG (network, or a version that is not published)."

# 4. The container made again on the same volume.
if podman container exists "$NAME" 2>/dev/null; then
  say "Stopping $NAME (up to 60 s, so the database shuts down cleanly)"
  podman stop -t 60 "$NAME" >/dev/null
  podman rm "$NAME" >/dev/null
fi
say "Starting $NAME on $IMAGE:$TAG (ports $HTTPS_PORT and $HTTP_PORT, volume $VOLUME, self-update on)"
podman run -d --name "$NAME" --restart unless-stopped \
  --label ai.hawk.appliance=app --security-opt label=disable \
  -v "$SOCKET:/run/hawk/engine.sock" \
  -p "$HTTPS_PORT:8443" -p "$HTTP_PORT:8080" \
  -v "$VOLUME:/data" "$IMAGE:$TAG" >/dev/null

# 5. Wait until it answers (the database is brought up to date as it starts).
say "Waiting for Hawk AI to start (up to 5 minutes)"
for _ in $(seq 1 60); do
  STATE="$(podman inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$NAME" 2>/dev/null || echo gone)"
  case "$STATE" in
    "running healthy") break ;;
    running*) sleep 5 ;;
    *) podman logs --tail 40 "$NAME" 2>&1 || true; fail "the container stopped ($STATE). Its last lines are above; the volume is untouched: run this script with the version you had to go back." ;;
  esac
done
VERSION="$(podman inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$NAME" 2>/dev/null || true)"
case "$STATE" in
  "running healthy") say "Hawk AI ${VERSION:-} is up: https://localhost:$HTTPS_PORT (self-update is on: Settings → Updates)" ;;
  *) say "Hawk AI ${VERSION:-} is still starting ($STATE): give it a minute, then open https://localhost:$HTTPS_PORT" ;;
esac
