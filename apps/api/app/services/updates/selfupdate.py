"""Self-update of Hawk AI in one container (infra/Dockerfile.appliance): Update now and auto-update, as the updater
(apps/updater) does them for the multi-container install, when the container was started with the container engine's
socket at /run/hawk/engine.sock (opt-in: `--self-update` in the install commands, https://docs.cyquake.com/t/install).

The API never touches the socket. It checks the version as for any update (the registry's digest, the release
workflow's signature) and writes request.json in /data/updater, as it does for the updater; the rest is done by root,
through the allowlisted client of app/services/updates/engine.py:

  in this container, the s6 service "selfupdate" (hawk-appliance self-update), every 5 s:
    0. the heartbeat (updater.json): the engine answers, this container is found (its label ai.hawk.appliance=app and
       its hostname) and runs <UPDATE_IMAGE>-appliance; else why not, which the page shows;
    1. pull <UPDATE_IMAGE>-appliance@sha256:… (only that repository, only by digest; its RepoDigests checked);
    2. a backup with the version that runs, by the existing mechanism (python -m app.cli.backup --trigger …), while
       the database still runs in this container;
    3. a short-lived helper container from the NEW image, with only the socket and the data volume, labelled
       ai.hawk.appliance=helper, removed by the engine when it exits (AutoRemove): hawk-appliance self-replace.
  the helper (``self_replace``):
    4. stop this container (60 s: every service finishes and PostgreSQL shuts down cleanly) and rename it
       <name>-previous; copy the database folder aside (/data/postgres.previous) for an exact rollback;
    5. make the new container with this one's settings (name, volumes and mounts, ports, environment, restart policy,
       labels, network, the socket) on the new image, and start it;
    6. wait up to UPDATE_START_TIMEOUT_SECONDS (150) for it: running, healthy where its health check has run, and the new
       API's ack.json (the same check as the updater's);
    7. on success remove <name>-previous and the copy; otherwise stop and remove the new container, put the database
       folder back, rename <name>-previous back and start it (the version before, with its data);
    8. write the outcome in /data/updater (status.json, events.jsonl, history.json), which the new (or the old) API
       reads when it starts, then exit.

Every step is printed to the container's log, where the audit trail of the API (updates.changed) is joined by the
service's and the helper's "[self-update]" lines.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets
import shutil
import socket as socketlib
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.services.updates import companion
from app.services.updates.engine import LABEL, EngineClient, EngineError, EngineRefused, EngineUnavailable, repository_of

SOCKET = "/run/hawk/engine.sock"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
VERSION_LABEL = "org.opencontainers.image.version"
PARKED = "-previous"
DEFAULT_NETWORKS = {"bridge", "podman", "default", "host", "none"}
STOP_SECONDS = 60
#: The application's user (1000): the files in /data/updater stay its own, written by root or not.
APP_UID = 1000
HISTORY = 20
UNREACHABLE = "Hawk AI can't reach the container engine on this machine"

Step = Callable[[str], None]


class Refused(Exception):
    """The update was not started: nothing was changed."""


def now_iso(now: float | None = None) -> str:
    when = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.timezone.utc)
    return when.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def display_version(version: str) -> str:
    parts = [int(p) if p.isdigit() else 0 for p in str(version or "").split(".")[:3]]
    parts += [0] * (3 - len(parts))
    return "HK-" + ".".join(f"{n:02d}" for n in parts)


def say(line: str) -> None:
    """The audit trail on the container's log (docker logs): one line per step."""

    print(f"[self-update] {companion_oneline(line)}", flush=True)


def companion_oneline(text: Any) -> str:
    return re.sub(r"[\u0000-\u001f\u007f]+", " ", str(text or ""))[:2000]


# ---- Files shared with the API (app/services/updates/companion.py), kept the application user's ---------------------


def _own(file: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            os.chown(file, APP_UID, APP_UID)
        except OSError:
            pass


def write_json(file: Path, value: Any, mode: int = 0o644) -> None:
    companion.write_json(file, value, mode)
    _own(file)


def append_event(directory: Path, event: dict[str, Any], keep: int = 200) -> None:
    file = Path(directory) / "events.jsonl"
    lines: list[str] = []
    try:
        lines = file.read_text(encoding="utf-8").splitlines()[-(keep - 1) :]
    except OSError:
        pass
    lines.append(json.dumps(event))
    temp = file.with_name(f".events.{secrets.token_hex(4)}.tmp")
    temp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(temp, 0o644)
    os.replace(temp, file)
    _own(file)


def failed_versions(directory: Path) -> set[str]:
    return {str(e.get("to")) for e in companion.events(directory, 500) if e.get("type") == "rolled-back" and e.get("to")}


def finish(directory: Path, status: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """The outcome, where the API reads it: status.json, an event, the history."""

    status = {**status, **result, "step": "", "at": now_iso(), "finishedAt": now_iso()}
    write_json(directory / "status.json", status)
    event = {
        "at": now_iso(),
        "type": {"done": "switch", "rolled-back": "rolled-back", "unchanged": "unchanged"}.get(result["state"], result["state"]),
        "action": "update",
        "from": result.get("from", ""),
        "to": result.get("to") or status.get("version", ""),
        "by": status.get("by", ""),
        "automatic": bool(status.get("automatic")),
        "error": result.get("error", ""),
        "backup": result.get("backup", ""),
    }
    append_event(directory, event)
    history = companion.read_json(directory / "history.json")
    write_json(directory / "history.json", [status, *(history if isinstance(history, list) else [])][:HISTORY])
    error = result.get("error") or ""
    say(f"{display_version(event['to']) if event['to'] else 'update'}: {result['state']}{f' ({error})' if error else ''}")
    return status


# ---- This container ----------------------------------------------------------------------------------------------------


def container_name(container: dict[str, Any]) -> str:
    return str(container.get("Name") or "").lstrip("/")


def own_ids() -> list[str]:
    """This container's id, from the files the engine mounts for it (Docker: …/containers/<id>/hostname; Podman:
    …/containers/<id>/userdata/…)."""

    try:
        text = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return []
    return list(dict.fromkeys(re.findall(r"/containers/([0-9a-f]{64})/", text)))


def find_self(engine: EngineClient, *, hostname: str | None = None, names: tuple[str, ...] = ()) -> dict[str, Any]:
    """This container, as the engine knows it: by its id (mountinfo), its hostname (the id's first 12 characters unless
    --hostname was given) or its name. It must carry the label ai.hawk.appliance=app (set by the install command)."""

    hostname = hostname if hostname is not None else socketlib.gethostname()
    tried: list[str] = []
    for candidate in [*own_ids(), hostname, *names]:
        if not candidate or candidate in tried:
            continue
        tried.append(candidate)
        try:
            found = engine.inspect(candidate)
        except EngineUnavailable:
            raise
        except EngineError:
            continue
        cfg = found.get("Config") or {}
        if str(found.get("Id") or "").startswith(candidate) or cfg.get("Hostname") == hostname:
            labels = cfg.get("Labels") or {}
            if labels.get(LABEL) != "app":
                raise Refused(f"This container was started without the label {LABEL}=app, which self-update finds it by: make it again with the command for self-update below.")
            return found
    raise Refused("The engine answers, but this container is not among its containers (another engine's socket?).")


# ---- The heartbeat ---------------------------------------------------------------------------------------------------


def heartbeat(engine: EngineClient | None, directory: Path, *, socket_path: str = SOCKET, names: tuple[str, ...] = (), hostname: str | None = None) -> dict[str, Any]:
    """updater.json, as the updater writes it, so the API shows whether this container can update itself and why not."""

    beat: dict[str, Any] = {"at": now_iso(), "mode": "appliance", "project": "", "image": engine.repository if engine else "", "engine": "", "engineName": "", "engineError": "", "socket": "", "services": {}, "manages": False}
    if engine is None:  # the service passes none when nothing is mounted at the socket's path
        beat["engine"] = "none"
        beat["engineError"] = f"{UNREACHABLE}: the container was started without the engine's socket ({socket_path})."
    else:
        try:
            engine.ping()
            beat["engineName"] = engine.engine_name()
            me = find_self(engine, names=names, hostname=hostname)
            runs = (me.get("Config") or {}).get("Image") or ""
            beat["services"] = {"appliance": runs}
            beat["socket"] = next((str(m.get("Source") or "") for m in me.get("Mounts") or [] if m.get("Destination") == socket_path), "")
            if repository_of(runs) != engine.repository:
                beat["engineError"] = f"This container runs {runs or 'another image'}, not {engine.repository}: it is not replaced."
            else:
                beat["engine"] = "ok"
                beat["manages"] = True
        except EngineUnavailable as error:
            beat["engine"] = "error"
            beat["engineError"] = f"{UNREACHABLE}: {error}"
        except (EngineError, Refused) as error:
            beat["engine"] = "error"
            beat["engineError"] = str(error)
    write_json(Path(directory) / "updater.json", beat)
    return beat


# ---- The new container's settings ----------------------------------------------------------------------------------------


def clone_spec(container: dict[str, Any], old_image: dict[str, Any] | None, image: str) -> dict[str, Any]:
    """The create request for the same container on ``image``: what it was started with (its HostConfig: mounts, ports,
    restart policy, capabilities; its own environment and labels; its network), not what the old image set."""

    cfg = container.get("Config") or {}
    img = (old_image or {}).get("Config") or {}
    image_env = set(img.get("Env") or [])
    labels = {k: v for k, v in (cfg.get("Labels") or {}).items() if (img.get("Labels") or {}).get(k) != v}
    labels[LABEL] = "app"
    host = dict(container.get("HostConfig") or {})
    spec: dict[str, Any] = {
        "Image": image,
        "Env": [entry for entry in cfg.get("Env") or [] if entry not in image_env],
        "Labels": labels,
        "HostConfig": host,
    }
    same = lambda a, b: json.dumps(a) == json.dumps(b)  # noqa: E731
    if cfg.get("ExposedPorts") and not same(cfg.get("ExposedPorts"), img.get("ExposedPorts")):
        spec["ExposedPorts"] = cfg["ExposedPorts"]
    for key in ("Cmd", "Entrypoint", "Healthcheck"):
        if cfg.get(key) and not same(cfg.get(key), img.get(key)):
            spec[key] = cfg[key]
    for key in ("User", "WorkingDir", "Hostname", "Domainname"):
        if key == "Hostname" and str(container.get("Id") or "").startswith(str(cfg.get(key) or "-")):
            continue  # the engine's own (the id): the new container gets its own
        if cfg.get(key) and cfg.get(key) != img.get(key):
            spec[key] = cfg[key]
    for key in ("StopTimeout", "StopSignal"):
        if cfg.get(key) not in (None, "") and cfg.get(key) != img.get(key):
            spec[key] = cfg[key]
    networks = [(name, n) for name, n in ((container.get("NetworkSettings") or {}).get("Networks") or {}).items() if name not in DEFAULT_NETWORKS]
    if networks:
        cid = str(container.get("Id") or "")
        endpoints = {}
        for name, n in networks:
            aliases = [a for a in (n or {}).get("Aliases") or [] if not cid.startswith(a)]
            endpoints[name] = {"Aliases": aliases} if aliases else {}
        spec["NetworkingConfig"] = {"EndpointsConfig": endpoints}
    return spec


def _mount_of(container: dict[str, Any], destination: str) -> str:
    """The engine's own reference for a mount (a volume's name, or a path on the machine), as Binds takes it."""

    for mount in container.get("Mounts") or []:
        if mount.get("Destination") == destination:
            return str(mount.get("Name") or mount.get("Source") or "") if mount.get("Type") == "volume" else str(mount.get("Source") or "")
    return ""


def helper_spec(me: dict[str, Any], image: str, args: list[str], *, socket_path: str = SOCKET) -> dict[str, Any]:
    """The helper: the new image, hawk-appliance self-replace as root, only the data volume and the socket, no network,
    the same capabilities and security options as this container, removed by the engine when it exits."""

    data = _mount_of(me, "/data")
    sock = _mount_of(me, socket_path)
    if not data or not sock:
        raise Refused("This container's data volume (/data) or the engine's socket was not found among its mounts.")
    host = me.get("HostConfig") or {}
    # The same reference the engine shows for this container's own mounts (so it gives the helper nothing new).
    binds = [b for b in host.get("Binds") or [] if str(b).split(":")[1:2] in (["/data"], [socket_path])]
    mounts = [m for m in host.get("Mounts") or [] if isinstance(m, dict) and m.get("Target") in ("/data", socket_path)]
    if not binds and not mounts:
        binds = [f"{data}:/data", f"{sock}:{socket_path}"]
    helper_host: dict[str, Any] = {
        "Binds": binds,
        "Mounts": mounts,
        "AutoRemove": True,
        "RestartPolicy": {"Name": "no"},
        "NetworkMode": "none",
        "CapDrop": host.get("CapDrop") or [],
        "CapAdd": host.get("CapAdd") or [],
        "SecurityOpt": host.get("SecurityOpt") or [],
        "ReadonlyRootfs": bool(host.get("ReadonlyRootfs")),
        "Tmpfs": host.get("Tmpfs") or {},
    }
    if not mounts:
        helper_host.pop("Mounts")
    return {
        "Image": image,
        "User": "0",
        "Entrypoint": ["/usr/local/bin/hawk-appliance"],
        "Cmd": ["self-replace", *args],
        "Env": [f"UPDATE_IMAGE={repository_of(image).removesuffix('-appliance')}", f"UPDATE_START_TIMEOUT_SECONDS={os.environ.get('UPDATE_START_TIMEOUT_SECONDS') or 150}"],
        "Labels": {LABEL: "helper"},
        "Healthcheck": {"Test": ["NONE"]},
        "HostConfig": helper_host,
    }


# ---- The service's side (in this container) ----------------------------------------------------------------------------


def backup_file_from(output: str) -> str:
    """The backup's path, from python -m app.cli.backup's "  → /data/backups/<file>.hkbackup (…)" line."""

    for line in output.splitlines():
        match = re.search(r"→\s+(\S+\.hkbackup)", line)
        if match:
            return match.group(1)
    return ""


def check_request(engine: EngineClient, directory: Path, request: dict[str, Any]) -> tuple[str, str]:
    images = request.get("images")
    if not isinstance(images, dict) or set(images) != {"appliance"}:
        raise Refused("The request names no image, or another image than Hawk AI's appliance.")
    ref = str(images["appliance"])
    if repository_of(ref) != engine.repository or "@" not in ref or not DIGEST.match(ref.split("@", 1)[1]) or ref.lower().split("@")[0] != engine.repository:
        raise Refused(f"{ref[:160]} is not {engine.repository} by digest: refused.")
    version = str(request.get("version") or "")
    if not VERSION.match(version):
        raise Refused(f"{version[:40] or 'No version'} is not a version.")
    if request.get("automatic") and version in failed_versions(directory):
        raise Refused(f"{display_version(version)} failed to start before: it is never installed automatically again.")
    return ref, version


def hand_over(
    engine: EngineClient,
    directory: Path,
    request: dict[str, Any],
    *,
    backup: Callable[[str], str],
    step: Step,
    names: tuple[str, ...] = (),
    hostname: str | None = None,
    socket_path: str = SOCKET,
) -> dict[str, Any]:
    """Steps 1–3: pull, back up, start the helper. Returns how it ended here: ``handed-over`` (the helper finishes and
    writes the outcome), or ``unchanged``/``refused``/``failed`` with nothing changed."""

    ref, version = check_request(engine, directory, request)
    target = display_version(version)
    me = find_self(engine, names=names, hostname=hostname)
    runs = (me.get("Config") or {}).get("Image") or ""
    if repository_of(runs) != engine.repository:
        raise Refused(f"This container runs {runs}, not {engine.repository}: it is not replaced.")
    old_image = _inspect_image(engine, me.get("Image"))
    from_version = str((((old_image or {}).get("Config") or {}).get("Labels") or {}).get(VERSION_LABEL) or "")
    step(f"Downloading {ref} (Hawk AI keeps running)")
    pulled = engine.pull(ref.split("@", 1)[1])
    if pulled.get("Id") and pulled.get("Id") == me.get("Image"):
        return {"state": "unchanged", "reason": f"Hawk AI already runs {target}.", "from": from_version, "to": version}
    step(f"Backing up before the update to {target}")
    try:
        saved = backup(f"Before the update to {target}")
    except Exception as error:  # noqa: BLE001 - without a backup nothing is changed
        return {"state": "failed", "error": f"The backup before the update failed ({error}): nothing was changed.", "from": from_version, "to": version}
    if not saved:
        return {"state": "failed", "error": "The backup before the update failed: nothing was changed.", "from": from_version, "to": version}
    step(f"Handing over to {target}: Hawk AI stops for the few seconds the new version takes to start")
    args = ["--container", str(me["Id"]), "--image", ref, "--version", version, "--from", from_version, "--backup", saved]
    name = f"{container_name(me)}-update-{secrets.token_hex(3)}"
    made = engine.create(name, helper_spec(me, ref, args, socket_path=socket_path), like=me)
    engine.start(made["Id"])
    say(f"Helper {name} started from {ref}: it replaces {container_name(me)}.")
    return {"state": "handed-over", "from": from_version, "to": version, "backup": saved, "helper": name}


def tick(engine: EngineClient | None, directory: Path, *, beat: bool, backup: Callable[[str], str], names: tuple[str, ...] = (), hostname: str | None = None, socket_path: str = SOCKET) -> dict[str, Any] | None:
    """One pass of the service: the heartbeat, then the request if there is one (as the updater's tick)."""

    directory.mkdir(parents=True, exist_ok=True)
    state = heartbeat(engine, directory, socket_path=socket_path, names=names, hostname=hostname) if beat else companion.read_json(directory / "updater.json") or {}
    request_file = directory / "request.json"
    request = companion.read_json(request_file)
    if not isinstance(request, dict):
        if request_file.exists():
            request_file.unlink(missing_ok=True)
        return None
    request_file.unlink(missing_ok=True)
    status: dict[str, Any] = {
        "id": str(request.get("id") or "")[:64],
        "action": str(request.get("action") or "update")[:20],
        "tag": str(request.get("tag") or "")[:80],
        "version": str(request.get("version") or "")[:20],
        "by": str(request.get("by") or "")[:200],
        "automatic": bool(request.get("automatic")),
        "state": "running",
        "step": "Starting",
        "startedAt": now_iso(),
    }

    def save(**patch: Any) -> None:
        status.update(patch, at=now_iso())
        write_json(directory / "status.json", status)
        if patch.get("step"):
            say(str(patch["step"]))

    save()
    say(f"Update to {status['version'] or status['tag']} asked by {status['by'] or 'Hawk AI'}{' (auto-update)' if status['automatic'] else ''}.")
    try:
        if status["action"] != "update":
            result = {"state": "refused", "error": "Only updates are done here: restart the container on the machine that runs it."}
        elif engine is None or not state.get("manages"):
            result = {"state": "refused", "error": str(state.get("engineError") or UNREACHABLE)}
        else:
            result = hand_over(engine, directory, request, backup=backup, step=lambda text: save(step=text), names=names, hostname=hostname, socket_path=socket_path)
    except (Refused, EngineRefused) as error:
        result = {"state": "refused", "error": str(error)}
    except Exception as error:  # noqa: BLE001 - nothing was changed: it failed before stopping anything
        result = {"state": "failed", "error": str(error)}
    if result["state"] == "handed-over":
        save(step=f"Switching to {display_version(result['to'])}: Hawk AI restarts on it", helper=result.get("helper", ""), backup=result.get("backup", ""), **{"from": result.get("from", "")})
        return status
    return finish(directory, status, result)


# ---- The helper's side (a short-lived container of the new image) ------------------------------------------------------


def make_wait_ready(engine: EngineClient, directory: Path, *, timeout: float = 150.0, settle: float = 15.0, poll: float = 2.0, clock=time.time, sleep=time.sleep):
    """Ready when the new container runs, is healthy where its health check has run, and the new API wrote ack.json
    (as the updater waits). Podman runs health checks only with systemd: a check still "starting" once the new API
    answered and stayed up for ``settle`` seconds counts as up."""

    def wait_ready(*, since: float, version: str, container_id: str) -> None:
        deadline = since + timeout
        acked_at: float | None = None
        waiting = "the new version to start"
        while True:
            state = engine.inspect(container_id).get("State") or {}
            if not state.get("Running"):
                raise RuntimeError(f"The new version stopped (exit code {state.get('ExitCode', '?')}).")
            health = str((state.get("Health") or {}).get("Status") or "")
            if health == "unhealthy":
                raise RuntimeError("The new version is unhealthy.")
            ack = companion.read_json(Path(directory) / "ack.json") or {}
            if _started_after(ack, since) and ack.get("version") == version:
                acked_at = acked_at if acked_at is not None else clock()
            if acked_at is not None and (health in ("", "healthy") or clock() - acked_at >= settle):
                return
            waiting = "the new API to say it started" if acked_at is None else "its health check"
            if clock() > deadline:
                raise RuntimeError(f"Hawk AI did not come up within {round(timeout)} s (waiting for {waiting}).")
            sleep(poll)

    return wait_ready


def _started_after(ack: dict[str, Any], since: float) -> bool:
    try:
        started = dt.datetime.fromisoformat(str(ack.get("startedAt")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return False
    return started >= since - 1


def _inspect_image(engine: EngineClient, ref: Any) -> dict[str, Any] | None:
    try:
        return engine.inspect_image(str(ref or ""))
    except EngineRefused:
        raise
    except EngineError:
        return None


class Database:
    """The database folder copied aside while the old container is stopped: a rollback puts it back exactly as it was
    (the new version's migrations may have changed it)."""

    def __init__(self, data: Path = Path("/data")) -> None:
        self.folder = Path(data) / "postgres"
        self.copy = Path(data) / "postgres.previous"

    def keep(self) -> None:
        if self.copy.exists():
            shutil.rmtree(self.copy)
        if not self.folder.is_dir():
            return
        size = sum(f.stat().st_size for f in self.folder.rglob("*") if f.is_file() and not f.is_symlink())
        free = shutil.disk_usage(self.folder.parent).free
        if free < size * 1.1 + 64 * 1024 * 1024:
            raise _NothingChanged(f"Not enough free space in the volume to keep the database aside ({size // 1_048_576} MB needed, {free // 1_048_576} MB free): nothing was changed.")
        shutil.copytree(self.folder, self.copy, symlinks=True)
        # Owners and modes as they were (PostgreSQL refuses a data folder that is not its own, 0700).
        for current, dirs, files in os.walk(self.folder):
            rel = Path(current).relative_to(self.folder)
            for name in [".", *dirs, *files]:
                source = Path(current) / name if name != "." else Path(current)
                target = self.copy / rel / name if name != "." else self.copy / rel
                info = source.lstat()
                try:
                    os.lchown(target, info.st_uid, info.st_gid)
                except OSError:
                    pass
                if not source.is_symlink():
                    os.chmod(target, info.st_mode & 0o7777)

    def put_back(self) -> bool:
        if not self.copy.is_dir():
            return False
        if self.folder.exists():
            shutil.rmtree(self.folder)
        os.replace(self.copy, self.folder)
        return True

    def drop(self) -> None:
        if self.copy.exists():
            shutil.rmtree(self.copy, ignore_errors=True)


class _NothingChanged(Exception):
    pass


def self_replace(
    engine: EngineClient,
    *,
    container: str,
    image: str,
    version: str,
    from_version: str = "",
    backup: str = "",
    wait_ready: Callable[..., None],
    database: Database | None = None,
    step: Step = lambda _t: None,
    now: Callable[[], float] = time.time,
    stop_seconds: int = STOP_SECONDS,
) -> dict[str, Any]:
    """Steps 4–7: replace the container ``container`` by the same on ``image``, or put it back."""

    database = database or Database()
    target = display_version(version)
    base = {"from": from_version, "to": version, "backup": backup}
    old = engine.inspect(container)
    if ((old.get("Config") or {}).get("Labels") or {}).get(LABEL) != "app":
        return {**base, "state": "refused", "error": f"{container_name(old) or container} is not Hawk AI's container: not replaced."}
    if repository_of(image) != engine.repository or repository_of((old.get("Config") or {}).get("Image")) != engine.repository:
        return {**base, "state": "refused", "error": f"Only {engine.repository} is replaced, by {engine.repository}: refused."}
    name = container_name(old)
    old_image = _inspect_image(engine, old.get("Image"))
    spec = clone_spec(old, old_image, image)

    parked = False
    kept = False
    created = ""
    try:
        try:
            stale = engine.inspect(f"{name}{PARKED}")
            if ((stale.get("Config") or {}).get("Labels") or {}).get(LABEL) == "app" and stale.get("Id") != old.get("Id"):
                engine.remove(stale["Id"])
        except EngineRefused:
            raise
        except EngineError:
            pass
        step(f"Stopping Hawk AI: every service finishes its work and saves (up to {stop_seconds} s)")
        engine.stop(old["Id"], stop_seconds)
        engine.rename(old["Id"], f"{name}{PARKED}")
        parked = True
        step("Keeping the database aside, for a rollback")
        database.keep()
        kept = True
        step(f"Starting {target} with the same settings")
        made = engine.create(name, spec, like=old)
        created = made["Id"]
        since = now()
        engine.start(created)
        step(f"Waiting for {target} to be healthy")
        wait_ready(since=since, version=version, container_id=created)
    except _NothingChanged as error:
        _put_back(engine, old, name, parked=parked, created=created, database=None, step=step)
        return {**base, "state": "failed", "error": str(error)}
    except Exception as error:  # noqa: BLE001 - whatever went wrong, the version before comes back
        restored = _put_back(engine, old, name, parked=parked, created=created, database=database if kept else None, step=step)
        out = {**base, "state": "rolled-back", "error": str(error), "databaseRestored": restored}
        if kept and not restored:
            out.update(
                needsAttention=True,
                stopped=True,
                error=f"{error} The data kept aside could not be put back, so Hawk AI was left stopped. Restore the backup taken "
                "before the update, then start the container.",
            )
        return out
    try:
        engine.remove(old["Id"])
    except EngineError as error:
        say(f"The previous container {name}{PARKED} could not be removed ({error}): remove it by hand.")
    database.drop()
    return {**base, "state": "done"}


def _put_back(engine: EngineClient, old: dict[str, Any], name: str, *, parked: bool, created: str, database: Database | None, step: Step) -> bool:
    step("Going back to the version before, with its data")
    if created:
        for action in (lambda: engine.stop(created, 10), lambda: engine.remove(created)):
            try:
                action()
            except EngineError:
                pass
    restored = False
    if database is not None:
        try:
            restored = database.put_back()
        except Exception as error:  # noqa: BLE001 - a failed put-back is said, and the version before is not started on it
            step(f"The database kept aside could not be put back ({error})")
    if parked:
        try:
            engine.rename(old["Id"], name)
        except EngineError as error:
            step(f"The container before could not get its name back ({error})")
    if database is not None and not restored:
        # The version before would run on the new version's data: it stays stopped, for an operator.
        step("Leaving Hawk AI stopped: its data could not be put back")
        return restored
    engine.start(old["Id"])
    return restored


__all__ = [
    "Database",
    "EngineClient",
    "Refused",
    "SOCKET",
    "UNREACHABLE",
    "backup_file_from",
    "clone_spec",
    "find_self",
    "finish",
    "hand_over",
    "heartbeat",
    "helper_spec",
    "make_wait_ready",
    "self_replace",
    "tick",
]
