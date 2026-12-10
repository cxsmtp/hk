"""The container engine's API for the one-container install's self-update (app/services/updates/selfupdate.py): the
Docker-compatible REST API that Docker and Podman both serve, over the Unix socket mounted at /run/hawk/engine.sock.

The socket is as powerful as the engine (with Docker or rootful Podman, as root on the machine), so every request goes
through one place, ``EngineClient.request``, which allows only what self-update needs:

  GET    /_ping, /version                                  is the engine there, and which one
  POST   /images/create?fromImage=<prefix>-appliance&tag=sha256:…   pull Hawk AI's own image, by digest only
  GET    /images/<ref>/json                                what the old image set, and the pulled one's digests
  GET    /containers/<id>/json                             inspect a container
  POST   /containers/create?name=…                         only Hawk AI's image by digest, carrying our label, with
                                                           no mount, device, capability or privilege that the
                                                           container it is made like does not already have
  POST   /containers/<id>/start|stop|rename|wait           only a container carrying the label
  DELETE /containers/<id>                                  ai.hawk.appliance (app or helper)

Anything else is refused before it is sent (EngineRefused). Never used by the API process itself: only by the
appliance's root-run self-update service and the short-lived helper container (infra/appliance, hawk-appliance).
"""

from __future__ import annotations

import base64
import errno
import json
import re
from typing import Any
from urllib.parse import quote

import httpx

API = "/v1.41"
LABEL = "ai.hawk.appliance"
ROLES = {"app", "helper"}
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_ID = r"(?P<id>[A-Za-z0-9][A-Za-z0-9_.-]{0,127})"

#: (method, path) the engine may be asked; ``action`` names what a container route does.
ROUTES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^/_ping$")),
    ("GET", re.compile(r"^/version$")),
    ("POST", re.compile(r"^/images/create$")),
    ("GET", re.compile(r"^/images/(?P<ref>[^/]+)/json$")),
    ("GET", re.compile(rf"^/containers/{_ID}/json$")),
    ("POST", re.compile(r"^/containers/create$")),
    ("POST", re.compile(rf"^/containers/{_ID}/(?P<action>start|stop|rename|wait)$")),
    ("DELETE", re.compile(rf"^/containers/{_ID}$")),
)


class EngineError(Exception):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class EngineRefused(EngineError):
    """Hawk AI never makes this call to the engine: refused before anything was sent."""


class EngineUnavailable(EngineError):
    """The socket is not there, cannot be used, or nothing answers on it."""


def repository_of(ref: Any) -> str:
    """"ghcr.io/org/app:1.2.3" or "…@sha256:…" → "ghcr.io/org/app" (lower case)."""

    value = str(ref or "").strip().lower().split("@")[0]
    slash = value.rfind("/")
    colon = value.rfind(":")
    return value[:colon] if colon > slash else value


def route(method: str, path: str) -> re.Match[str] | None:
    for allowed_method, pattern in ROUTES:
        if method == allowed_method:
            found = pattern.match(path)
            if found:
                return found
    return None


def unreachable(error: BaseException, socket_path: str) -> str:
    """Why the engine cannot be used, in words an owner can act on."""

    current: BaseException | None = error
    seen = 0
    while current is not None and seen < 10:
        code = getattr(current, "errno", None)
        if code in (errno.EACCES, errno.EPERM):
            return (
                f"Hawk AI may not use the container engine's socket at {socket_path} (permission denied). "
                "With SELinux (Fedora, RHEL), start the container with --security-opt label=disable; "
                "otherwise mount the socket of the user who runs the container (rootless Podman: $XDG_RUNTIME_DIR/podman/podman.sock)."
            )
        if code in (errno.ENOENT, errno.ENOTDIR):
            return f"There is no container engine socket at {socket_path}: the container was started without it."
        if code == errno.ECONNREFUSED:
            return f"Nothing answers on {socket_path}: the engine's API service is not running (Podman: systemctl --user enable --now podman.socket)."
        current = current.__cause__ or current.__context__
        seen += 1
    text = str(error) or error.__class__.__name__
    if "Permission denied" in text:
        return unreachable(PermissionError(errno.EACCES, text), socket_path)
    if "No such file" in text:
        return unreachable(FileNotFoundError(errno.ENOENT, text), socket_path)
    return f"The container engine does not answer on {socket_path}: {text[:200]}"


class EngineClient:
    """The allowlisted client. ``image_prefix`` is UPDATE_IMAGE (ghcr.io/cxsmtp/hk): only <prefix>-appliance is pulled
    or run."""

    def __init__(
        self,
        socket_path: str,
        *,
        image_prefix: str,
        registry_token: str = "",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.socket_path = socket_path
        self.repository = f"{repository_of(image_prefix)}-appliance"
        self._token = registry_token
        self._transport = transport
        self.timeout = timeout
        #: Every call made, as "METHOD /path" (what the audit log and the tests read).
        self.calls: list[str] = []

    # ---- The one door ------------------------------------------------------------------------------------------------

    def request(self, method: str, path: str, *, params: dict[str, Any] | None = None, body: Any = None, headers: dict[str, str] | None = None, timeout: float | None = None, raw: bool = False) -> Any:
        method = method.upper()
        found = route(method, path)
        if not found:
            raise EngineRefused(f"{method} {path[:120]} is not one of the calls Hawk AI makes to the container engine: refused.")
        self._check(method, path, found, params or {}, body)
        return self._send(method, path, params=params, body=body, headers=headers, timeout=timeout, raw=raw)

    def _send(self, method: str, path: str, *, params: dict[str, Any] | None = None, body: Any = None, headers: dict[str, str] | None = None, timeout: float | None = None, raw: bool = False) -> Any:
        transport = self._transport or httpx.HTTPTransport(uds=self.socket_path)
        wait = self.timeout if timeout is None else timeout
        self.calls.append(f"{method} {path}")
        try:
            with httpx.Client(transport=transport, base_url="http://engine", timeout=wait) as client:
                response = client.request(method, API + path, params=params, json=body, headers=headers)
        except httpx.TimeoutException as error:
            raise EngineUnavailable(f"No answer from the container engine within {round(wait)} s.") from error
        except (httpx.TransportError, OSError) as error:
            raise EngineUnavailable(unreachable(error, self.socket_path)) from error
        if response.status_code >= 400:
            message = response.text.strip() or f"The engine answered {response.status_code}."
            try:
                detail = response.json()
                if isinstance(detail, dict):
                    message = str(detail.get("message") or detail.get("cause") or message)
            except ValueError:
                pass
            raise EngineError(message[:300], response.status_code)
        if raw:
            return response.content
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            return response.text

    # ---- What each allowed call may carry -------------------------------------------------------------------------------

    def _check(self, method: str, path: str, found: re.Match[str], params: dict[str, Any], body: Any) -> None:
        if path == "/images/create":
            image, tag = str(params.get("fromImage") or ""), str(params.get("tag") or "")
            if repository_of(image) != self.repository or image.lower() != self.repository or not DIGEST.match(tag):
                raise EngineRefused(f"Only {self.repository} is pulled, and only by digest: {image[:120]}:{tag[:80]} refused.")
            return
        if path == "/containers/create":
            raise EngineRefused("A container is made with create(), which checks what it is given.")
        groups = found.groupdict()
        container = groups.get("id")
        if container and (method != "GET"):
            self._owned(container)
        if groups.get("action") == "rename":
            name = str(params.get("name") or "")
            if not NAME.match(name):
                raise EngineRefused(f"{name[:80]} is not a container name.")

    def _owned(self, container: str) -> dict[str, Any]:
        """Only Hawk AI's own containers (labelled at install, or made by self-update) are ever changed."""

        found = self.inspect(container)
        role = ((found.get("Config") or {}).get("Labels") or {}).get(LABEL)
        if role not in ROLES:
            raise EngineRefused(f"{str(found.get('Name') or container).lstrip('/')[:80]} is not Hawk AI's container (no {LABEL} label): it is never changed.")
        return found

    # ---- The calls ----------------------------------------------------------------------------------------------------

    def ping(self) -> bool:
        return bool(self.request("GET", "/_ping", timeout=10, raw=True) is not None)

    def version(self) -> dict[str, Any]:
        answer = self.request("GET", "/version", timeout=10)
        return answer if isinstance(answer, dict) else {}

    def engine_name(self) -> str:
        info = self.version()
        names = " ".join(str(c.get("Name") or "") for c in info.get("Components") or [] if isinstance(c, dict))
        return "Podman" if "podman" in names.lower() or "podman" in str(info.get("Platform") or "").lower() else "Docker"

    def inspect(self, name_or_id: str) -> dict[str, Any]:
        return self.request("GET", f"/containers/{quote(name_or_id, safe='')}/json")

    def inspect_image(self, ref: str) -> dict[str, Any]:
        return self.request("GET", f"/images/{quote(ref, safe='')}/json")

    def pull(self, digest: str) -> dict[str, Any]:
        """Pull <prefix>-appliance@<digest>; the answer streams progress lines, any of which may carry the error. The
        engine checks the content against the digest; the image's RepoDigests are checked here too."""

        headers = {}
        if self._token:
            auth = json.dumps({"username": "token", "password": self._token, "serveraddress": self.repository.split("/")[0]}).encode()
            headers["X-Registry-Auth"] = base64.urlsafe_b64encode(auth).decode().rstrip("=")
        text = self.request("POST", "/images/create", params={"fromImage": self.repository, "tag": digest}, headers=headers, timeout=15 * 60, raw=True).decode("utf-8", errors="replace")
        for line in text.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and (event.get("error") or event.get("errorDetail")):
                detail = (event.get("errorDetail") or {}).get("message") or event.get("error")
                raise EngineError(f"Pulling {self.repository}@{digest} failed: {detail}")
        ref = f"{self.repository}@{digest}"
        image = self.inspect_image(ref)
        if not any(str(d).lower() == ref for d in image.get("RepoDigests") or []):
            raise EngineRefused(f"{ref} does not match the digest asked for: not used.")
        return image

    def create(self, name: str, spec: dict[str, Any], *, like: dict[str, Any]) -> dict[str, Any]:
        """Make a container: only Hawk AI's image by digest, with our label, and nothing ``like`` (the container it
        is made like: this one) does not already have."""

        if not NAME.match(name):
            raise EngineRefused(f"{name[:80]} is not a container name.")
        image = str(spec.get("Image") or "")
        if repository_of(image) != self.repository or "@" not in image or not DIGEST.match(image.split("@", 1)[1]):
            raise EngineRefused(f"Only {self.repository} by digest is run: {image[:160]} refused.")
        if (spec.get("Labels") or {}).get(LABEL) not in ROLES:
            raise EngineRefused(f"A container self-update makes carries the {LABEL} label.")
        why = beyond(spec.get("HostConfig") or {}, like.get("HostConfig") or {})
        if why:
            raise EngineRefused(f"The new container would have more than this one: {why}. Refused.")
        endpoints = dict(((spec.get("NetworkingConfig") or {}).get("EndpointsConfig")) or {})
        if len(endpoints) > 1:
            # API 1.41 takes one network at create; the appliance is on one (its own, or the default).
            first = next(iter(endpoints.items()))
            spec = {**spec, "NetworkingConfig": {"EndpointsConfig": dict([first])}}
        return self._send("POST", "/containers/create", params={"name": name}, body=spec)

    def start(self, container_id: str) -> None:
        try:
            self.request("POST", f"/containers/{quote(container_id, safe='')}/start")
        except EngineError as error:
            if error.status != 304:
                raise

    def stop(self, container_id: str, seconds: int = 60) -> None:
        try:
            self.request("POST", f"/containers/{quote(container_id, safe='')}/stop", params={"t": seconds}, timeout=seconds + 30)
        except EngineError as error:
            if error.status != 304:
                raise

    def rename(self, container_id: str, name: str) -> None:
        self.request("POST", f"/containers/{quote(container_id, safe='')}/rename", params={"name": name})

    def remove(self, container_id: str) -> None:
        self.request("DELETE", f"/containers/{quote(container_id, safe='')}", params={"force": "true"})

    def wait(self, container_id: str, timeout: float) -> int:
        answer = self.request("POST", f"/containers/{quote(container_id, safe='')}/wait", timeout=timeout)
        return int((answer or {}).get("StatusCode", -1))


def _mounts(host: dict[str, Any]) -> set[tuple[str, str]]:
    """(source, target) of every bind and volume in a HostConfig, from Binds and Mounts."""

    out: set[tuple[str, str]] = set()
    for bind in host.get("Binds") or []:
        parts = str(bind).split(":")
        if len(parts) >= 2:
            out.add((parts[0], parts[1]))
    for mount in host.get("Mounts") or []:
        if isinstance(mount, dict):
            out.add((str(mount.get("Source") or ""), str(mount.get("Target") or "")))
    return out


def beyond(new: dict[str, Any], old: dict[str, Any]) -> str:
    """'' when a HostConfig gives no more than another; else what it adds (a privilege, a capability, a mount, a
    device, the host's namespaces)."""

    if new.get("Privileged") and not old.get("Privileged"):
        return "privileged"
    added = set(new.get("CapAdd") or []) - set(old.get("CapAdd") or [])
    if added:
        return f"the capabilities {', '.join(sorted(map(str, added)))}"
    mounts = _mounts(new) - _mounts(old)
    if mounts:
        return f"the mounts {', '.join(f'{s}:{t}' for s, t in sorted(mounts))[:200]}"
    devices = {json.dumps(d, sort_keys=True) for d in new.get("Devices") or []} - {json.dumps(d, sort_keys=True) for d in old.get("Devices") or []}
    if devices:
        return "devices"
    for key in ("PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"):
        if (new.get(key) or "") == "host" and (old.get(key) or "") != "host":
            return f"the host's {key[:-4].lower()} namespace"
    if (new.get("NetworkMode") or "") == "host" and (old.get("NetworkMode") or "") != "host":
        return "the host's network"
    opts = {str(o) for o in new.get("SecurityOpt") or []} - {str(o) for o in old.get("SecurityOpt") or []}
    if opts:
        return f"the security options {', '.join(sorted(opts))[:160]}"
    return ""
