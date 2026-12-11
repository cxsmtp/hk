"""Self-update of Hawk AI in one container (app/services/updates/selfupdate.py, engine.py; infra/appliance's
hawk-appliance self-update and self-replace): the engine's API allowlist, Hawk AI's own image only and by digest, only
Hawk AI's own containers, the whole switch through a helper container (pull, backup, stop, rename, the new container
with the same settings, health, removal of the old one), the rollback with the database put back, the fallback to the
two commands (for Podman and Docker) with the reason when there is no socket or it cannot be used, and the host-side
automation offered instead. The container engine is a fake that answers as Docker's API does, behind httpx's
MockTransport, and once on a real Unix socket."""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import json
import os
import socketserver
import threading
from pathlib import Path
from urllib.parse import parse_qs, unquote

import httpx
import pytest

from app.services import appliance, appliance_automation
from app.services.updates import companion, selfupdate
from app.services.updates.engine import EngineClient, EngineError, EngineRefused, EngineUnavailable, beyond, unreachable
from app.services.updates.registry import UpdateError
from tests.sigstore_helpers import make_world
from tests.test_updates import FakeGhcr, make_service

PREFIX = "ghcr.io/cxsmtp/hk"
REPO = f"{PREFIX}-appliance"
SOCK = "/run/hawk/engine.sock"
UTC = dt.timezone.utc


def digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


class FakeEngine:
    """Docker's API over a mock transport: containers, images, a registry of Hawk AI's versions. Starting a new Hawk AI
    container plays the new API's start: it writes ack.json (unless ``comes_up`` is False)."""

    def __init__(self, updater: Path, *, running="0.2.0", comes_up=True, health="healthy", engine_name="Podman Engine", label=True):
        self.updater = updater
        self.comes_up = comes_up
        self.health = health
        self.engine_name = engine_name
        self.calls: list[str] = []
        self.images: dict[str, dict] = {}
        self.containers: dict[str, dict] = {}
        self.registry = {digest(v): v for v in ("0.1.0", "0.2.0", "0.3.0")}
        old = self.add_image(digest(running))
        self.me = self.add_container(
            "hawk-ai",
            image=old,
            labels={"ai.hawk.appliance": "app"} if label else {},
            binds=["hawk-ai:/data", f"/run/user/1000/podman/podman.sock:{SOCK}"],
            mounts=[{"Type": "volume", "Name": "hawk-ai", "Source": "/var/lib/containers/storage/volumes/hawk-ai/_data", "Destination": "/data"}, {"Type": "bind", "Source": "/run/user/1000/podman/podman.sock", "Destination": SOCK}],
            env=["HAWK_HOST=hawk.example.com", "PATH=/usr/bin", "HAWK_APPLIANCE=1"],
            running=True,
        )
        self.foreign = self.add_container("postgres-other", image=self.add_image(digest("other"), repo="docker.io/library/postgres", version=""), labels={}, binds=[], mounts=[], env=[], running=True)

    def add_image(self, image_digest: str, *, repo: str = REPO, version: str | None = None) -> dict:
        version = self.registry.get(image_digest, "") if version is None else version
        image = {
            "Id": "sha256:" + hashlib.sha256(("image" + image_digest).encode()).hexdigest(),
            "RepoDigests": [f"{repo}@{image_digest}"],
            "Config": {"Env": ["PATH=/usr/bin", "HAWK_APPLIANCE=1"], "Labels": {"org.opencontainers.image.version": version} if version else {}, "ExposedPorts": {"8443/tcp": {}, "8080/tcp": {}}, "Healthcheck": {"Test": ["CMD", "true"]}},
        }
        self.images[image["Id"]] = image
        return image

    def add_container(self, name: str, *, image: dict, labels: dict, binds: list[str], mounts: list[dict], env: list[str], running: bool, host: dict | None = None) -> dict:
        cid = hashlib.sha256((name + str(len(self.containers)) + str(self.calls)).encode()).hexdigest()
        repo = image["RepoDigests"][0]
        container = {
            "Id": cid,
            "Name": f"/{name}",
            "Image": image["Id"],
            "Config": {"Image": repo, "Hostname": cid[:12], "Labels": {**image["Config"]["Labels"], **labels}, "Env": env, "ExposedPorts": {"8443/tcp": {}, "8080/tcp": {}}},
            "HostConfig": host or {"Binds": binds, "PortBindings": {"8443/tcp": [{"HostPort": "443"}], "8080/tcp": [{"HostPort": "80"}]}, "RestartPolicy": {"Name": "unless-stopped"}, "SecurityOpt": ["label=disable"], "CapAdd": [], "CapDrop": []},
            "Mounts": mounts,
            "NetworkSettings": {"Networks": {"podman": {}}},
            "State": {"Running": running, "ExitCode": 0, "Health": {"Status": "healthy"}},
        }
        self.containers[cid] = container
        return container

    def find(self, ref: str) -> dict | None:
        for container in self.containers.values():
            if container["Id"].startswith(ref) or container["Name"] == f"/{ref}":
                return container
        return None

    def named(self, name: str) -> dict | None:
        return next((c for c in self.containers.values() if c["Name"] == f"/{name}"), None)

    def handler(self, request: httpx.Request) -> httpx.Response:
        raw = request.url.raw_path.decode()
        path, _, query = raw.partition("?")
        assert path.startswith("/v1.41/"), path
        segments = [unquote(s) for s in path[len("/v1.41") :].split("/")]
        route = "/".join(segments)
        params = {k: v[0] for k, v in parse_qs(query).items()}
        method = request.method
        self.calls.append(f"{method} {route}")
        body = json.loads(request.content) if request.content else None
        if route == "/_ping":
            return httpx.Response(200, text="OK")
        if route == "/version":
            return httpx.Response(200, json={"Version": "5.2.0", "Components": [{"Name": self.engine_name}]})
        if route == "/images/create":
            image_digest = params["tag"]
            if image_digest not in self.registry:
                return httpx.Response(200, text=json.dumps({"error": "manifest unknown"}) + "\n")
            self.add_image(image_digest)
            return httpx.Response(200, text=json.dumps({"status": "Pulling"}) + "\n" + json.dumps({"status": "Downloaded newer image"}) + "\n")
        if segments[1] == "images" and segments[-1] == "json":
            ref = "/".join(segments[2:-1])
            found = next((i for i in self.images.values() if i["Id"] == ref or ref in i["RepoDigests"]), None)
            return httpx.Response(200, json=found) if found else httpx.Response(404, json={"message": f"no such image: {ref}"})
        if route == "/containers/create":
            name = params["name"]
            if self.named(name):
                return httpx.Response(409, json={"message": f"the name {name} is already in use"})
            image = next(i for i in self.images.values() if body["Image"] in i["RepoDigests"])
            made = self.add_container(name, image=image, labels=body.get("Labels") or {}, binds=[], mounts=[], env=body.get("Env") or [], running=False, host=body.get("HostConfig"))
            made["Config"]["Labels"] = body.get("Labels") or {}
            made["Spec"] = body
            made["State"]["Health"] = {"Status": "starting"}
            return httpx.Response(201, json={"Id": made["Id"], "Warnings": []})
        if segments[1] == "containers":
            container = self.find(segments[2])
            if not container:
                return httpx.Response(404, json={"message": f"no such container: {segments[2]}"})
            action = segments[3] if len(segments) > 3 else ""
            if method == "GET" and action == "json":
                return httpx.Response(200, json=container)
            if method == "DELETE":
                del self.containers[container["Id"]]
                return httpx.Response(204)
            if action == "start":
                container["State"]["Running"] = True
                image = self.images[container["Image"]]
                version = image["Config"]["Labels"].get("org.opencontainers.image.version")
                if container["Config"]["Labels"].get("ai.hawk.appliance") == "app" and container is not self.me:
                    container["State"]["Health"] = {"Status": self.health}
                    if self.comes_up:
                        companion.write_json(self.updater / "ack.json", {"version": version, "startedAt": dt.datetime.now(UTC).isoformat().replace("+00:00", "Z")})
                    else:
                        container["State"]["Running"] = False
                        container["State"]["ExitCode"] = 3
                return httpx.Response(204)
            if action == "stop":
                container["State"]["Running"] = False
                return httpx.Response(204)
            if action == "rename":
                container["Name"] = f"/{params['name']}"
                return httpx.Response(204)
            if action == "wait":
                return httpx.Response(200, json={"StatusCode": 0})
        return httpx.Response(404, json={"message": f"unknown route {route}"})

    def client(self, **kw) -> EngineClient:
        return EngineClient(SOCK, image_prefix=PREFIX, transport=httpx.MockTransport(self.handler), **kw)


@pytest.fixture()
def updater(tmp_path: Path) -> Path:
    path = tmp_path / "updater"
    path.mkdir()
    return path


def data_volume(tmp_path: Path) -> selfupdate.Database:
    pg = tmp_path / "data" / "postgres"
    (pg / "base").mkdir(parents=True)
    (pg / "PG_VERSION").write_text("16\n")
    (pg / "base" / "1").write_text("the database before the update")
    return selfupdate.Database(tmp_path / "data")


def request(version="0.3.0", *, automatic=False, ref=None) -> dict:
    return {"id": "abc123", "action": "update", "tag": version, "version": version, "images": {"appliance": ref or f"{REPO}@{digest(version)}"}, "by": "owner@example.com", "automatic": automatic}


def no_backup(_reason: str) -> str:
    raise AssertionError("no backup was expected")


# ---- The allowlist ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/containers/json"),
        ("POST", "/containers/abc/exec"),
        ("POST", "/exec/abc/start"),
        ("POST", "/build"),
        ("GET", "/info"),
        ("POST", "/containers/abc/kill"),
        ("POST", "/volumes/create"),
        ("DELETE", "/images/abc"),
        ("POST", "/images/load"),
        ("GET", "/containers/abc/archive"),
        ("PUT", "/containers/abc/archive"),
        ("POST", "/containers/../../build"),
    ],
)
def test_calls_outside_the_allowlist_are_refused_before_anything_is_sent(tmp_path, method, path):
    fake = FakeEngine(tmp_path)
    engine = fake.client()
    with pytest.raises(EngineRefused, match="not one of the calls Hawk AI makes"):
        engine.request(method, path)
    assert fake.calls == [] and engine.calls == []


def test_only_hawk_ais_own_image_is_pulled_and_only_by_digest(tmp_path):
    fake = FakeEngine(tmp_path)
    engine = fake.client()
    for image, tag in (("docker.io/evil/miner", digest("x")), (f"{PREFIX}-api", digest("0.3.0")), (REPO, "latest"), (REPO + "x", digest("0.3.0")), ("GHCR.IO/CXSMTP/HK-APPLIANCE/../evil", digest("x"))):
        with pytest.raises(EngineRefused, match="is pulled, and only by digest"):
            engine.request("POST", "/images/create", params={"fromImage": image, "tag": tag})
    assert fake.calls == []
    # The service refuses a request for a foreign image before the engine is asked anything.
    (tmp_path / "request.json").write_text(json.dumps(request(ref="docker.io/evil/miner@" + digest("x"))))
    selfupdate.heartbeat(fake.client(), tmp_path, hostname=fake.me["Id"][:12])
    status = selfupdate.tick(fake.client(), tmp_path, beat=False, backup=no_backup, hostname=fake.me["Id"][:12])
    assert status["state"] == "refused" and "is not ghcr.io/cxsmtp/hk-appliance by digest" in status["error"]
    assert not any(c.startswith("POST /images/create") for c in fake.calls)
    # A pull whose result does not carry the digest asked for is not used.
    fake.registry[digest("0.4.0")] = "0.4.0"
    real = fake.handler

    def other_image(request: httpx.Request) -> httpx.Response:
        response = real(request)
        if request.method == "GET" and "/images/" in request.url.raw_path.decode():
            return httpx.Response(200, json={"Id": "sha256:" + "e" * 64, "RepoDigests": [f"{REPO}@{digest('something else')}"]})
        return response

    tampered = EngineClient(SOCK, image_prefix=PREFIX, transport=httpx.MockTransport(other_image))
    with pytest.raises(EngineRefused, match="does not match the digest asked for"):
        tampered.pull(digest("0.4.0"))


def test_only_hawk_ais_own_containers_are_changed_and_a_new_one_never_gets_more(tmp_path):
    fake = FakeEngine(tmp_path)
    engine = fake.client()
    other = fake.foreign["Id"]
    for call in (lambda: engine.stop(other), lambda: engine.start(other), lambda: engine.remove(other), lambda: engine.rename(other, "x"), lambda: engine.wait(other, 5)):
        with pytest.raises(EngineRefused, match="is not Hawk AI's container"):
            call()
    assert fake.foreign["State"]["Running"] is True and other in fake.containers
    me = engine.inspect(fake.me["Id"])  # reading is allowed
    with pytest.raises(EngineRefused, match="not a container name"):
        engine.rename(me["Id"], "x; rm -rf /")
    good = {"Image": f"{REPO}@{digest('0.3.0')}", "Labels": {"ai.hawk.appliance": "app"}, "HostConfig": dict(me["HostConfig"])}
    for spec, why in (
        ({**good, "Image": "docker.io/library/alpine@" + digest("a")}, "Only ghcr.io/cxsmtp/hk-appliance by digest is run"),
        ({**good, "Image": f"{REPO}:latest"}, "by digest is run"),
        ({**good, "Labels": {}}, "carries the ai.hawk.appliance label"),
        ({**good, "HostConfig": {**good["HostConfig"], "Privileged": True}}, "privileged"),
        ({**good, "HostConfig": {**good["HostConfig"], "Binds": [*good["HostConfig"]["Binds"], "/:/host"]}}, "the mounts /:/host"),
        ({**good, "HostConfig": {**good["HostConfig"], "CapAdd": ["SYS_ADMIN"]}}, "the capabilities SYS_ADMIN"),
        ({**good, "HostConfig": {**good["HostConfig"], "PidMode": "host"}}, "the host's pid namespace"),
        ({**good, "HostConfig": {**good["HostConfig"], "NetworkMode": "host"}}, "the host's network"),
        ({**good, "HostConfig": {**good["HostConfig"], "Devices": [{"PathOnHost": "/dev/sda"}]}}, "devices"),
    ):
        with pytest.raises(EngineRefused, match=why):
            engine.create("hawk-ai-new", spec, like=me)
    with pytest.raises(EngineRefused, match="create\\(\\)"):
        engine.request("POST", "/containers/create", params={"name": "x"}, body=good)
    assert not any(c.startswith("POST /containers/create") for c in fake.calls)
    assert beyond(me["HostConfig"], me["HostConfig"]) == ""


# ---- The switch ---------------------------------------------------------------------------------------------------------


def run_helper(fake: FakeEngine, helper: dict, updater: Path, database: selfupdate.Database, *, timeout=150.0) -> dict:
    """What hawk-appliance self-replace does in the helper container: its arguments are the ones it was created with."""

    args = helper["Spec"]["Cmd"]
    assert args[0] == "self-replace"
    opts = dict(zip(args[1::2], args[2::2]))
    clock = {"t": 1_000_000.0}

    def tick_clock(seconds: float) -> None:
        clock["t"] += seconds

    engine = fake.client()
    status = companion.read_json(updater / "status.json") or {}
    steps: list[str] = []
    result = selfupdate.self_replace(
        engine,
        container=opts["--container"],
        image=opts["--image"],
        version=opts["--version"],
        from_version=opts["--from"],
        backup=opts["--backup"],
        wait_ready=selfupdate.make_wait_ready(engine, updater, timeout=timeout, settle=15, poll=2, clock=lambda: clock["t"], sleep=tick_clock),
        database=database,
        step=steps.append,
        now=lambda: clock["t"],
    )
    selfupdate.finish(updater, status, result)
    result["steps"] = steps
    return result


def test_update_now_pulls_backs_up_hands_over_to_a_helper_that_replaces_the_container_with_the_same_settings(tmp_path, updater):
    fake = FakeEngine(updater)
    database = data_volume(tmp_path)
    backups: list[str] = []

    def backup(reason: str) -> str:
        backups.append(reason)
        return "/data/backups/hawk-2026-12-10.hkbackup"

    host = fake.me["Id"][:12]
    beat = selfupdate.heartbeat(fake.client(), updater, hostname=host)
    assert beat["manages"] is True and beat["engineName"] == "Podman" and beat["socket"] == "/run/user/1000/podman/podman.sock"
    (updater / "request.json").write_text(json.dumps(request()))
    status = selfupdate.tick(fake.client(), updater, beat=True, backup=backup, hostname=host)
    # The service pulled by digest, took the backup, started the helper, and left the rest to it.
    assert status["state"] == "running" and status["step"].startswith("Switching to HK-00.03.00") and status["from"] == "0.2.0"
    assert backups == ["Before the update to HK-00.03.00"]
    assert f"POST /images/create" in fake.calls and not (updater / "request.json").exists()
    helper = fake.named(status["helper"])
    spec = helper["Spec"]
    assert spec["Image"] == f"{REPO}@{digest('0.3.0')}" and spec["Entrypoint"] == ["/usr/local/bin/hawk-appliance"] and spec["User"] == "0"
    assert spec["Labels"] == {"ai.hawk.appliance": "helper"}
    assert spec["HostConfig"]["AutoRemove"] is True and spec["HostConfig"]["NetworkMode"] == "none"
    assert sorted(spec["HostConfig"]["Binds"]) == sorted(["hawk-ai:/data", f"/run/user/1000/podman/podman.sock:{SOCK}"])
    assert helper["State"]["Running"] is True and fake.me["State"]["Running"] is True, "Hawk AI keeps running until the helper stops it"
    assert companion.companion_state(updater)["busy"] is True

    result = run_helper(fake, helper, updater, database)
    assert result["state"] == "done", result
    new = fake.named("hawk-ai")
    assert new is not fake.me and new["State"]["Running"] and new["Config"]["Image"] == f"{REPO}@{digest('0.3.0')}"
    assert fake.me["Id"] not in fake.containers and fake.named("hawk-ai-previous") is None, "the old container is removed"
    created = new["Spec"]
    # The same settings: mounts (the volume and the socket), ports, restart policy, security options, the label, and
    # the container's own environment, not what the old image set.
    assert created["HostConfig"]["Binds"] == fake.me["HostConfig"]["Binds"]
    assert created["HostConfig"]["PortBindings"] == {"8443/tcp": [{"HostPort": "443"}], "8080/tcp": [{"HostPort": "80"}]}
    assert created["HostConfig"]["RestartPolicy"] == {"Name": "unless-stopped"} and created["HostConfig"]["SecurityOpt"] == ["label=disable"]
    assert created["Labels"]["ai.hawk.appliance"] == "app" and created["Env"] == ["HAWK_HOST=hawk.example.com"]
    assert "Hostname" not in created
    # In order: stopped and kept aside, then the new one; the database copy is gone once it runs.
    stopped = fake.calls.index(f"POST /containers/{fake.me['Id']}/stop")
    renamed = fake.calls.index(f"POST /containers/{fake.me['Id']}/rename")
    assert stopped < renamed and "POST /containers/create" in fake.calls[renamed:]
    assert not database.copy.exists() and (database.folder / "base" / "1").exists()
    assert result["steps"][0].startswith("Stopping Hawk AI")
    # Where the new API reads the outcome when it starts.
    final = json.loads((updater / "status.json").read_text())
    assert final["state"] == "done" and final["id"] == "abc123" and final["to"] == "0.3.0" and final["backup"].endswith(".hkbackup")
    event = companion.events(updater, 1)[0]
    assert event["type"] == "switch" and event["to"] == "0.3.0" and event["from"] == "0.2.0" and event["by"] == "owner@example.com"
    assert companion.companion_state(updater)["busy"] is False
    # Only allowlisted calls were made.
    assert all(c.split(" ")[1].split("/")[1] in ("_ping", "version", "images", "containers") for c in fake.calls)


def test_a_version_that_does_not_come_up_is_rolled_back_with_its_database_and_never_installed_automatically_again(tmp_path, updater):
    fake = FakeEngine(updater, comes_up=False)
    database = data_volume(tmp_path)
    host = fake.me["Id"][:12]
    selfupdate.heartbeat(fake.client(), updater, hostname=host)
    (updater / "request.json").write_text(json.dumps(request()))
    status = selfupdate.tick(fake.client(), updater, beat=False, backup=lambda _r: "/data/backups/b.hkbackup", hostname=host)
    helper = fake.named(status["helper"])

    real_keep = database.keep

    def keep_then_migrate() -> None:
        real_keep()
        (database.folder / "base" / "1").write_text("migrated by the new version")

    database.keep = keep_then_migrate  # type: ignore[method-assign]
    result = run_helper(fake, helper, updater, database)
    assert result["state"] == "rolled-back" and "The new version stopped (exit code 3)" in result["error"] and result["databaseRestored"] is True
    # The new container is gone; the old one has its name back, runs, and has its database as it was.
    assert fake.named("hawk-ai") is fake.me and fake.me["State"]["Running"] is True
    assert fake.named("hawk-ai-previous") is None and len([c for c in fake.containers.values() if c["Config"]["Labels"].get("ai.hawk.appliance") == "app"]) == 1
    assert (database.folder / "base" / "1").read_text() == "the database before the update" and not database.copy.exists()
    event = companion.events(updater, 1)[0]
    assert event["type"] == "rolled-back" and event["to"] == "0.3.0"
    assert selfupdate.failed_versions(updater) == {"0.3.0"}
    (updater / "request.json").write_text(json.dumps(request(automatic=True)))
    again = selfupdate.tick(fake.client(), updater, beat=False, backup=no_backup, hostname=host)
    assert again["state"] == "refused" and "never installed automatically again" in again["error"]


def test_when_the_data_kept_aside_cannot_be_put_back_the_version_before_stays_stopped(tmp_path, updater):
    fake = FakeEngine(updater, comes_up=False)
    database = data_volume(tmp_path)
    host = fake.me["Id"][:12]
    selfupdate.heartbeat(fake.client(), updater, hostname=host)
    (updater / "request.json").write_text(json.dumps(request()))
    status = selfupdate.tick(fake.client(), updater, beat=False, backup=lambda _r: "/data/backups/b.hkbackup", hostname=host)
    helper = fake.named(status["helper"])

    def put_back_fails() -> bool:
        raise OSError("disk full")

    database.put_back = put_back_fails  # type: ignore[method-assign]
    result = run_helper(fake, helper, updater, database)
    assert result["state"] == "rolled-back" and result["databaseRestored"] is False, result
    assert result["needsAttention"] is True and result["stopped"] is True and "left stopped" in result["error"]
    # The container before has its name back but is not started on the new version's data.
    assert fake.named("hawk-ai") is fake.me and fake.me["State"]["Running"] is False


def test_an_unhealthy_or_slow_new_version_is_rolled_back_within_150_seconds(tmp_path, updater):
    for health, comes_up, why in (("unhealthy", True, "unhealthy"), ("starting", False, "did not come up within 150 s")):
        fake = FakeEngine(updater, health=health, comes_up=comes_up)
        if not comes_up:
            # Running, but the new API never says it started.
            fake.comes_up = True
            real = fake.handler

            def handler(request, real=real):
                response = real(request)
                (updater / "ack.json").unlink(missing_ok=True)
                return response

            fake.handler = handler  # type: ignore[method-assign]
        database = data_volume(tmp_path / health)
        (updater / "request.json").write_text(json.dumps(request()))
        host = fake.me["Id"][:12]
        selfupdate.heartbeat(fake.client(), updater, hostname=host)
        status = selfupdate.tick(fake.client(), updater, beat=False, backup=lambda _r: "/data/backups/b.hkbackup", hostname=host)
        result = run_helper(fake, fake.named(status["helper"]), updater, database)
        assert result["state"] == "rolled-back" and why in result["error"], result
        assert fake.named("hawk-ai") is fake.me and fake.me["State"]["Running"]


def test_podman_without_health_checks_counts_as_up_once_the_new_api_answered_and_stayed_up(tmp_path, updater):
    fake = FakeEngine(updater, health="starting")
    database = data_volume(tmp_path)
    host = fake.me["Id"][:12]
    selfupdate.heartbeat(fake.client(), updater, hostname=host)
    (updater / "request.json").write_text(json.dumps(request()))
    status = selfupdate.tick(fake.client(), updater, beat=False, backup=lambda _r: "/data/backups/b.hkbackup", hostname=host)
    assert run_helper(fake, fake.named(status["helper"]), updater, database)["state"] == "done"


def test_nothing_is_changed_when_the_backup_fails_or_the_version_already_runs(tmp_path, updater):
    fake = FakeEngine(updater)
    host = fake.me["Id"][:12]
    selfupdate.heartbeat(fake.client(), updater, hostname=host)

    def failing(_reason: str) -> str:
        raise RuntimeError("Cannot back up: the disk is full")

    (updater / "request.json").write_text(json.dumps(request()))
    status = selfupdate.tick(fake.client(), updater, beat=False, backup=failing, hostname=host)
    assert status["state"] == "failed" and "the disk is full" in status["error"] and "nothing was changed" in status["error"]
    assert fake.me["State"]["Running"] and not any("/containers/create" in c for c in fake.calls)
    (updater / "request.json").write_text(json.dumps(request("0.2.0")))
    status = selfupdate.tick(fake.client(), updater, beat=False, backup=no_backup, hostname=host)
    assert status["state"] == "unchanged"


# ---- Without the socket, or without permission --------------------------------------------------------------------------


def test_without_the_socket_the_page_says_why_and_gives_the_two_commands_for_podman_and_docker(tmp_path):
    ghcr = FakeGhcr(make_world(), kinds=("appliance",))
    service = make_service(tmp_path, ghcr, appliance_mode=True)
    service.check()
    # The service's heartbeat with no socket mounted.
    beat = selfupdate.heartbeat(None, tmp_path / "updater", socket_path=str(tmp_path / "nothing-here.sock"))
    assert beat["manages"] is False and beat["engineError"].startswith("Hawk AI can't reach the container engine on this machine")
    status = service.status()
    a = status["appliance"]
    assert a["selfUpdate"]["available"] is False and a["selfUpdate"]["reason"].startswith("Hawk AI can't reach the container engine on this machine")
    # Both engines, Podman first; the old field stays Docker's.
    assert list(a["commandTemplates"]) == ["podman", "docker"]
    assert a["commandTemplates"]["podman"][0] == "podman pull ghcr.io/cxsmtp/hk-appliance:{tag}"
    assert a["commandTemplates"]["docker"] == a["commandTemplate"] and a["commandTemplate"][0] == "docker pull ghcr.io/cxsmtp/hk-appliance:{tag}"
    assert a["restartCommands"] == {"podman": "podman restart -t 60 hawk-ai", "docker": "docker restart -t 60 hawk-ai"}
    # How to turn self-update on: the exact run command with the socket, per engine.
    enable = {v["id"]: v for v in a["selfUpdate"]["enable"]}
    assert list(enable) == ["podman-rootless", "podman-rootful", "podman-mac", "podman-windows", "docker"]
    assert '-v "$XDG_RUNTIME_DIR/podman/podman.sock:/run/hawk/engine.sock"' in enable["podman-rootless"]["lines"][-1]
    assert enable["podman-rootless"]["lines"][0] == "systemctl --user enable --now podman.socket"
    assert "sudo podman run" in enable["podman-rootful"]["lines"][-1] and "-v /run/podman/podman.sock:/run/hawk/engine.sock" in enable["podman-rootful"]["lines"][-1]
    assert "-v /var/run/docker.sock:/run/hawk/engine.sock" in enable["docker"]["lines"][-1]
    assert "podman info --format '{{.Host.RemoteSocket.Path}}'" in enable["podman-mac"]["lines"][-1]
    for variant in enable.values():
        assert "--label ai.hawk.appliance=app" in variant["lines"][-1] and "--security-opt label=disable" in variant["lines"][-1] and "-v hawk-ai:/data" in variant["lines"][-1]
    # Host-side automation instead.
    auto = {v["id"]: v for v in a["selfUpdate"]["hostAutomation"]}
    assert list(auto) == ["linux-podman", "linux-docker", "macos-podman", "macos-docker", "windows-podman", "windows-docker"]
    quadlet = "\n".join(auto["linux-podman"]["lines"])
    assert "AutoUpdate=registry" in quadlet and "systemctl --user enable --now podman-auto-update.timer" in quadlet and "Volume=hawk-ai:/data" in quadlet
    assert "launchctl load" in "\n".join(auto["macos-podman"]["lines"]) and "StartCalendarInterval" in "\n".join(auto["macos-podman"]["lines"])
    assert "Register-ScheduledTask" in "\n".join(auto["windows-docker"]["lines"])
    with pytest.raises(UpdateError) as refused:
        service.install("0.3.0")
    assert refused.value.status == 409 and "can't reach the container engine" in str(refused.value) and "docker pull ghcr.io/cxsmtp/hk-appliance:0.3.0" in str(refused.value)
    assert not (tmp_path / "updater" / "request.json").exists()
    service.save_settings({"auto": True})
    assert service.auto_update() is None and "can't reach the container engine" in service.settings()["lastAutoResult"]


def test_a_socket_hawk_ai_may_not_use_or_where_nothing_answers_gives_a_clear_reason(tmp_path):
    def denied(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[Errno 13] Permission denied", request=request) from PermissionError(13, "Permission denied")

    engine = EngineClient(SOCK, image_prefix=PREFIX, transport=httpx.MockTransport(denied))
    with pytest.raises(EngineUnavailable, match="may not use the container engine's socket at /run/hawk/engine.sock \\(permission denied\\).*label=disable"):
        engine.ping()
    sock = tmp_path / "engine.sock"
    sock.write_text("")  # there, so the heartbeat asks the engine
    beat = selfupdate.heartbeat(engine, tmp_path, socket_path=str(sock))
    assert beat["manages"] is False and beat["engine"] == "error"
    assert beat["engineError"].startswith("Hawk AI can't reach the container engine on this machine: Hawk AI may not use")
    assert "no container engine socket" in unreachable(FileNotFoundError(2, "No such file or directory"), SOCK)
    assert "Nothing answers" in unreachable(ConnectionRefusedError(111, "Connection refused"), SOCK)
    # A real path with no socket at all.
    missing = EngineClient(str(tmp_path / "none.sock"), image_prefix=PREFIX)
    with pytest.raises(EngineUnavailable, match="There is no container engine socket"):
        missing.ping()


def test_a_container_started_without_the_label_is_never_taken_for_hawk_ai(tmp_path, updater):
    fake = FakeEngine(updater, label=False)
    beat = selfupdate.heartbeat(fake.client(), updater, hostname=fake.me["Id"][:12])
    assert beat["manages"] is False and "without the label ai.hawk.appliance=app" in beat["engineError"]
    fake = FakeEngine(updater)
    beat = selfupdate.heartbeat(fake.client(), updater, hostname="someone-else")
    assert beat["manages"] is False and "not among its containers" in beat["engineError"]


# ---- With the socket: the page installs, and auto-update too ---------------------------------------------------------------


def test_with_self_update_the_one_container_install_updates_from_the_page_and_by_itself(tmp_path):
    ghcr = FakeGhcr(make_world(), kinds=("appliance",))
    records: list[dict] = []
    service = make_service(tmp_path, ghcr, appliance_mode=True, records=records)
    fake = FakeEngine(tmp_path / "updater")
    selfupdate.heartbeat(fake.client(), tmp_path / "updater", hostname=fake.me["Id"][:12])
    status = service.check()
    selfup = status["appliance"]["selfUpdate"]
    assert selfup["available"] is True and selfup["reason"] == "" and selfup["engine"] == "Podman"
    # The manual commands keep the socket the container has.
    assert "-v /run/user/1000/podman/podman.sock:/run/hawk/engine.sock" in status["appliance"]["commandTemplates"]["podman"][1]
    result = service.install("0.3.0", by="owner@example.com")
    sent = json.loads((tmp_path / "updater" / "request.json").read_text())
    assert result["version"] == "0.3.0" and sent["images"] == {"appliance": f"{REPO}@{ghcr.digest('appliance', '0.3.0')}"}
    assert "asked of the container's self-update" in records[-1]["reason"] and "every image signed by the release workflow" in records[-1]["reason"]
    with pytest.raises(UpdateError, match="already under way"):
        service.install("0.1.0")
    (tmp_path / "updater" / "request.json").unlink()
    service.save_settings({"auto": True, "channel": "latest"})
    assert service.auto_update() is not None
    assert json.loads((tmp_path / "updater" / "request.json").read_text())["automatic"] is True


# ---- A real Unix socket ------------------------------------------------------------------------------------------------


def test_the_client_talks_to_an_engine_on_a_unix_socket(tmp_path):
    fake = FakeEngine(tmp_path)

    class Handler(http.server.BaseHTTPRequestHandler):
        def address_string(self):
            return "engine"

        def log_message(self, *args):
            pass

        def _serve(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            response = fake.handler(httpx.Request(self.command, "http://engine" + self.path, content=body))
            self.send_response(response.status_code)
            self.send_header("Content-Length", str(len(response.content)))
            self.end_headers()
            self.wfile.write(response.content)

        do_GET = do_POST = do_DELETE = _serve

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    path = Path("/dev/shm" if os.path.isdir("/dev/shm") else tmp_path) / f"hk-engine-{os.getpid()}.sock"
    path.unlink(missing_ok=True)
    server = Server(str(path), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        engine = EngineClient(str(path), image_prefix=PREFIX)
        assert engine.ping() is True and engine.engine_name() == "Podman"
        assert engine.inspect(fake.me["Id"])["Name"] == "/hawk-ai"
        image = engine.pull(digest("0.3.0"))
        assert f"{REPO}@{digest('0.3.0')}" in image["RepoDigests"]
        with pytest.raises(EngineError):
            engine.inspect("no-such-container")
    finally:
        server.shutdown()
        server.server_close()
        path.unlink(missing_ok=True)


def test_the_commands_keep_names_and_ports_and_never_paste_what_is_not_a_name():
    env = {"HAWK_APPLIANCE_CONTAINER": "hawk-prod", "HAWK_APPLIANCE_VOLUME": "hawk_data", "PORT": "8443", "HTTP_REDIRECT_PORT": "8080"}
    sets = appliance.update_command_sets("0.4.0", env)
    assert sets["podman"][1].startswith("podman stop -t 60 hawk-prod && podman rm hawk-prod && podman run -d --name hawk-prod")
    assert sets["docker"] == appliance.update_commands("0.4.0", env)
    assert appliance.update_commands("0.4.0; rm -rf /", env)[0].endswith(":latest")
    assert appliance.run_command("latest", env, engine="docker", self_update=True, socket="/x; rm -rf /.sock").count("/var/run/docker.sock") == 1
    assert "-p 8443:8443 -p 8080:8080 -v hawk_data:/data" in appliance_automation.quadlet("stable", env).replace("PublishPort=8443:8443\nPublishPort=8080:8080\nVolume=hawk_data:/data", "-p 8443:8443 -p 8080:8080 -v hawk_data:/data")
    assert appliance.installer_command("1.2.3", engine="docker").startswith("docker run --rm -it --pull=always -v /var/run/docker.sock:/var/run/docker.sock -v hawk-ai:/hawk ")
    hours = {v["id"]: v for v in appliance_automation.host_automation("stable", env, hour=4)}
    assert "OnCalendar=*-*-* 04:15:00" in "\n".join(hours["linux-podman"]["lines"]) and "15 4 * * *" in "\n".join(hours["linux-docker"]["lines"])
    assert "Image=ghcr.io/cxsmtp/hk-appliance:stable" in "\n".join(hours["linux-podman"]["lines"])


def test_the_guide_gives_the_same_commands_as_the_page():
    """/settings/guide/install shows the commands for the default names (hawk-ai, ghcr.io/cxsmtp/hk-appliance, latest,
    03:15): exactly what Settings → Updates gives an installation with those names."""

    guide = (Path(__file__).resolve().parents[2] / "web/src/lib/guide/topics/install.ts").read_text(encoding="utf-8")
    lines = [line for v in appliance.self_update_commands("latest", {}) for line in v["lines"]]
    lines += [line for engine_lines in appliance.update_command_sets("latest", {}).values() for line in engine_lines]
    lines += [line for v in appliance_automation.host_automation("latest", {}) for line in v["lines"]]
    for line in lines:
        assert json.dumps(line, ensure_ascii=False) in guide, line[:120]
