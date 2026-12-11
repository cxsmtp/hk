"""Hawk AI in one container (infra/Dockerfile.appliance, ``ghcr.io/cxsmtp/hk-appliance``): what changes for the API.

The appliance runs PostgreSQL, Redis, the migrations, the API, the worker, beat, the console and Caddy in one container,
under s6-overlay, with everything it keeps in one volume (/data). Its image sets HAWK_APPLIANCE=1. In that mode:

- Settings → Updates cannot replace the container it runs in (there is no updater and, unless someone mounts it on
  purpose, no container engine socket): it shows the two commands that update it instead (pull the newer tag, then
  recreate the container on the same volume; the migrations run when it starts);
- the commands the log and the pages give (reset the administrator's password, put restored keys in place, restart)
  are the appliance's: ``docker exec <container> hawk …`` and ``docker restart <container>``.

The container's and the volume's names are the ones the install command uses (hawk-ai); HAWK_APPLIANCE_CONTAINER and
HAWK_APPLIANCE_VOLUME say otherwise when someone chose other names. The image is <UPDATE_IMAGE>-appliance.

Self-update (opt-in at install, app/services/updates/selfupdate.py): started with the container engine's socket mounted
at /run/hawk/engine.sock and the label ai.hawk.appliance=app, the container updates itself from Settings → Updates
(Update now and auto-update). Every command here comes for Podman and for Docker; Podman's rootless and rootful sockets
differ (rootless Podman is the one to prefer: its socket gives no more than the user who runs it already has).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

DEFAULT_CONTAINER = "hawk-ai"
DEFAULT_VOLUME = "hawk-ai"
DEFAULT_IMAGE_PREFIX = "ghcr.io/cxsmtp/hk"


def _env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def is_appliance(env: Mapping[str, str] | None = None) -> bool:
    return str(_env(env).get("HAWK_APPLIANCE") or "").strip().lower() in {"1", "true", "yes", "on"}


#: Container and volume names as Docker accepts them: anything else falls back to the default, so a command shown on
#: the page is always safe to paste.
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,254}$")


def _name(value: object, default: str) -> str:
    text = str(value or "").strip()
    return text if _NAME.match(text) else default


def container_name(env: Mapping[str, str] | None = None) -> str:
    return _name(_env(env).get("HAWK_APPLIANCE_CONTAINER"), DEFAULT_CONTAINER)


def volume_name(env: Mapping[str, str] | None = None) -> str:
    return _name(_env(env).get("HAWK_APPLIANCE_VOLUME"), DEFAULT_VOLUME)


def image(env: Mapping[str, str] | None = None) -> str:
    """The appliance's image, without a tag: <UPDATE_IMAGE>-appliance."""

    prefix = str(_env(env).get("UPDATE_IMAGE") or "").strip().lower()
    prefix = prefix if _IMAGE.match(prefix) else DEFAULT_IMAGE_PREFIX
    return f"{prefix}-appliance"


def _port(env: Mapping[str, str], name: str, default: int) -> int:
    try:
        value = int(str(env.get(name) or "").strip() or default)
    except ValueError:
        return default
    return value if 0 < value < 65536 else default


#: The label self-update finds its own container by (and the only containers it ever touches carry).
SELF_LABEL = "ai.hawk.appliance=app"
#: Where the container engine's socket is mounted inside the container for self-update.
ENGINE_SOCKET = "/run/hawk/engine.sock"
#: The engines a command is given for: Podman first, then Docker (the page and the guide show them in this order).
ENGINES = ("podman", "docker")
#: The engine's socket on the machine, as each kind of install has it. Podman on macOS and Windows runs in its own Linux
#: machine: ``podman info`` says where the socket is inside it (bash, then PowerShell).
SOCKETS = {
    "podman-rootless": "$XDG_RUNTIME_DIR/podman/podman.sock",
    "podman-rootful": "/run/podman/podman.sock",
    "podman-mac": "$(podman info --format '{{.Host.RemoteSocket.Path}}' | sed 's|^unix://||')",
    "podman-windows": "$((podman info --format '{{.Host.RemoteSocket.Path}}') -replace '^unix://','')",
    "docker": "/var/run/docker.sock",
}
SAFE_TAG = re.compile(r"^(?:[0-9A-Za-z._-]{1,64}|\{tag\})$")


def _tag(tag: str) -> str:
    return tag if SAFE_TAG.match(str(tag or "")) else "latest"


def _cli(engine: str) -> str:
    return "docker" if engine == "docker" else "sudo podman" if engine == "podman-rootful" else "podman"


def _engine_kind(engine: str) -> str:
    return "docker" if engine == "docker" else "podman"


def socket_option(engine: str = "docker", socket: str | None = None) -> str:
    """The options that give the container the engine's socket (self-update): the socket, the label it finds itself by,
    and SELinux's label turned off for it (Fedora and RHEL refuse a container the socket otherwise)."""

    engine = "podman-rootless" if engine == "podman" else engine
    path = socket if socket and _SOCKET_PATH.match(socket) else SOCKETS.get(engine, SOCKETS["docker"])
    mount = f'"{path}:{ENGINE_SOCKET}"' if "$" in path else f"{path}:{ENGINE_SOCKET}"
    return f"--label {SELF_LABEL} --security-opt label=disable -v {mount}"


#: A socket path the engine reported (the old container's mount), pasted into a command only when it is plainly a path.
_SOCKET_PATH = re.compile(r"^/[A-Za-z0-9_./-]{1,200}\.sock$")


def run_command(tag: str = "latest", env: Mapping[str, str] | None = None, *, engine: str = "docker", self_update: bool = True, socket: str | None = None) -> str:
    """The container as the install command makes it. Its settings (HAWK_HOST and the others given with -e) are kept
    in the volume, so the same short command brings it back on another version. ``engine``: docker, podman (rootless),
    podman-rootful, podman-mac or podman-windows; ``self_update`` (on unless asked otherwise) adds the engine's socket,
    so the container made again keeps itself up to date from then on."""

    env = _env(env)
    https_port = _port(env, "PORT", 443)
    http_port = _port(env, "HTTP_REDIRECT_PORT", 80)
    extra = f" {socket_option(engine, socket)}" if self_update else ""
    return (
        f"{_cli(engine)} run -d --name {container_name(env)} --restart unless-stopped{extra} "
        f"-p {https_port}:8443 -p {http_port}:8080 -v {volume_name(env)}:/data {image(env)}:{_tag(tag)}"
    )


def update_commands(tag: str = "latest", env: Mapping[str, str] | None = None, *, engine: str = "docker", self_update: bool = True, socket: str | None = None) -> list[str]:
    """The two commands that update (or roll back) the appliance to ``tag``, typed on the machine that runs it."""

    env = _env(env)
    name = container_name(env)
    cli = _cli(engine)
    return [
        f"{cli} pull {image(env)}:{_tag(tag)}",
        f"{cli} stop -t 60 {name} && {cli} rm {name} && {run_command(tag, env, engine=engine, self_update=self_update, socket=socket)}",
    ]


def update_command_sets(tag: str = "latest", env: Mapping[str, str] | None = None, *, self_update: bool = True, socket: str | None = None) -> dict[str, list[str]]:
    """The same two commands for Podman and for Docker (Podman first): {"podman": [...], "docker": [...]}. With
    self-update on, each keeps the engine's socket (Podman's as the engine reported it, else rootless Podman's)."""

    podman_socket = socket if socket and "docker" not in socket else None
    return {
        "podman": update_commands(tag, env, engine="podman", self_update=self_update, socket=podman_socket),
        "docker": update_commands(tag, env, engine="docker", self_update=self_update, socket=None),
    }


def self_update_commands(tag: str = "latest", env: Mapping[str, str] | None = None) -> list[dict[str, object]]:
    """How to turn self-update on: the container made again, on the same volume, with the engine's socket. One set per
    kind of install, Podman first (rootless, the one to prefer; rootful; on macOS and Windows), Docker last."""

    env = _env(env)
    name = container_name(env)

    def again(engine: str, before: list[str], *, separate: bool = False) -> list[str]:
        cli = _cli(engine)
        stop = [f"{cli} stop -t 60 {name}", f"{cli} rm {name}"] if separate else [f"{cli} stop -t 60 {name} && {cli} rm {name}"]
        return [*before, *stop, run_command(tag, env, engine=engine, self_update=True)]

    return [
        {
            "id": "podman-rootless",
            "engine": "podman",
            "label": "Podman (rootless, recommended)",
            "lines": again("podman-rootless", ["systemctl --user enable --now podman.socket", 'loginctl enable-linger "$USER"']),
            "note": "The socket of your own user's Podman: the container can do no more than you can. enable-linger keeps it running when you sign out.",
        },
        {
            "id": "podman-rootful",
            "engine": "podman",
            "label": "Podman (rootful)",
            "lines": again("podman-rootful", ["sudo systemctl enable --now podman.socket"]),
            "note": "The system's Podman socket is as powerful as root on this machine: prefer rootless Podman.",
        },
        {
            "id": "podman-mac",
            "engine": "podman",
            "label": "Podman on macOS",
            "lines": again("podman-mac", ["podman machine start"]),
            "note": "Podman's own Linux machine runs the container; podman info says where its socket is.",
        },
        {
            "id": "podman-windows",
            "engine": "podman",
            "label": "Podman on Windows (PowerShell)",
            "lines": again("podman-windows", ["podman machine start"], separate=True),
            "note": "Podman's own Linux machine runs the container; podman info says where its socket is.",
        },
        {
            "id": "docker",
            "engine": "docker",
            "label": "Docker",
            "lines": again("docker", []),
            "note": "Docker's socket is as powerful as root on this machine: only on a machine that runs nothing but Hawk AI.",
        },
    ]


def restart_command(env: Mapping[str, str] | None = None, *, engine: str = "docker") -> str:
    return f"{_cli(engine)} restart -t 60 {container_name(env)}"


def exec_command(command: str, env: Mapping[str, str] | None = None) -> str:
    """A command run inside the appliance as the application's user, with its settings (/usr/local/bin/hawk)."""

    return f"docker exec -it {container_name(env)} hawk {command}"


def status(running_version: str, env: Mapping[str, str] | None = None) -> dict[str, object]:
    """What Settings → Updates shows in place of the updater."""

    env = _env(env)
    return {
        "container": container_name(env),
        "volume": volume_name(env),
        "image": image(env),
        "commands": update_commands("latest", env),
        "commandSets": update_command_sets("latest", env),
        "restart": restart_command(env),
        "restartCommands": {engine: restart_command(env, engine=engine) for engine in ENGINES},
        "running": running_version,
    }


def installed_with_installer(env: Mapping[str, str] | None = None) -> bool:
    """Installed by the installer image (infra/installer/hawk-install.sh, which sets HAWK_INSTALLED_WITH=installer):
    it keeps the updater off, so Hawk AI is updated by running that image again."""

    return str(_env(env).get("HAWK_INSTALLED_WITH") or "").strip().lower() == "installer"


def installer_command(tag: str = "latest", env: Mapping[str, str] | None = None, *, engine: str = "podman") -> str:
    """The installer image run again on its volume (Podman's socket; Docker's is /var/run/docker.sock)."""

    env = _env(env)
    prefix = str(env.get("UPDATE_IMAGE") or "").strip().lower()
    prefix = prefix if _IMAGE.match(prefix) else DEFAULT_IMAGE_PREFIX
    volume = _name(env.get("HAWK_INSTALLER_VOLUME"), "hawk-ai")
    if engine == "docker":
        return f"docker run --rm -it --pull=always -v /var/run/docker.sock:/var/run/docker.sock -v {volume}:/hawk {prefix}-installer:{tag}"
    return (
        "podman run --rm -it --pull=always --security-opt label=disable -v /run/podman/podman.sock:/var/run/docker.sock "
        f"-v {volume}:/hawk {prefix}-installer:{tag}"
    )
