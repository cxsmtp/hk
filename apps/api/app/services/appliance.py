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


def run_command(tag: str = "latest", env: Mapping[str, str] | None = None) -> str:
    """The container as the install command makes it. Its settings (HAWK_HOST and the others given with -e) are kept
    in the volume, so the same short command brings it back on another version."""

    env = _env(env)
    https_port = _port(env, "PORT", 443)
    http_port = _port(env, "HTTP_REDIRECT_PORT", 80)
    return (
        f"docker run -d --name {container_name(env)} --restart unless-stopped "
        f"-p {https_port}:8443 -p {http_port}:8080 -v {volume_name(env)}:/data {image(env)}:{tag}"
    )


def update_commands(tag: str = "latest", env: Mapping[str, str] | None = None) -> list[str]:
    """The two commands that update (or roll back) the appliance to ``tag``, typed on the machine that runs it."""

    env = _env(env)
    name = container_name(env)
    return [
        f"docker pull {image(env)}:{tag}",
        f"docker stop -t 60 {name} && docker rm {name} && {run_command(tag, env)}",
    ]


def restart_command(env: Mapping[str, str] | None = None) -> str:
    return f"docker restart -t 60 {container_name(env)}"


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
        "restart": restart_command(env),
        "running": running_version,
    }


def installed_with_installer(env: Mapping[str, str] | None = None) -> bool:
    """Installed by the installer image (infra/installer/hawk-install.sh, which sets HAWK_INSTALLED_WITH=installer):
    it keeps the updater off, so Hawk AI is updated by running that image again."""

    return str(_env(env).get("HAWK_INSTALLED_WITH") or "").strip().lower() == "installer"


def installer_command(tag: str = "latest", env: Mapping[str, str] | None = None) -> str:
    """The installer image run again on its volume (Podman's socket; Docker's is /var/run/docker.sock)."""

    env = _env(env)
    prefix = str(env.get("UPDATE_IMAGE") or "").strip().lower()
    prefix = prefix if _IMAGE.match(prefix) else DEFAULT_IMAGE_PREFIX
    volume = _name(env.get("HAWK_INSTALLER_VOLUME"), "hawk-ai")
    return (
        "podman run --rm -it --pull=always --security-opt label=disable -v /run/podman/podman.sock:/var/run/docker.sock "
        f"-v {volume}:/hawk {prefix}-installer:{tag}"
    )
