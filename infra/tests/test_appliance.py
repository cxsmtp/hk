"""Hawk AI in one container (infra/Dockerfile.appliance, infra/appliance/, deploy/appliance/compose.yaml): every base
pinned, every service under s6-overlay as its own non-root user, PostgreSQL and Redis on 127.0.0.1 only, one volume,
secrets made once and owned by the one user that reads them, and the release building, smoke-testing, scanning and
signing it like the other images. Each test names what it guards, so that none of it can be undone by accident."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "infra/Dockerfile.appliance").read_text(encoding="utf-8")
ROOTFS = ROOT / "infra/appliance/rootfs"
S6 = ROOTFS / "etc/s6-overlay/s6-rc.d"
TOOL = ROOTFS / "usr/local/bin/hawk-appliance"
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
#: The parts handed in by name (the api, web and proxy images of the same commit), never pulled by these names.
NAMED_PARTS = {"hawk-api", "hawk-web", "hawk-proxy"}
#: Each service and the user it runs as (the table at the top of the Dockerfile).
SERVICE_USERS = {
    "postgres": "postgres",
    "redis": "redis",
    "api": "appuser",
    "worker": "appuser",
    "beat": "appuser",
    "web": "hawkweb",
    "proxy": "hawkproxy",
}
UIDS = {"postgres": 999, "redis": 998, "appuser": 1000, "hawkweb": 1001, "hawkproxy": 1002}


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def stage(name: str) -> str:
    return DOCKERFILE.split(f" AS {name}\n", 1)[1].split("\nFROM ", 1)[0]


def load_tool():
    loader = importlib.machinery.SourceFileLoader("hawk_appliance_tool", str(TOOL))
    spec = importlib.util.spec_from_loader("hawk_appliance_tool", loader)
    module = importlib.util.module_from_spec(spec)
    # No __pycache__ beside the tool in the image's folder.
    writing, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = writing
    return module


# ---- The image ---------------------------------------------------------------------------------------------------------


def test_every_base_is_pinned_by_digest_or_is_a_named_part_of_the_same_build() -> None:
    """CIS Docker 4.2 (trusted, pinned base images): third-party images by digest; the api, web and proxy parts are
    the images built (or published) for the same commit, handed in by name."""

    froms = re.findall(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", DOCKERFILE, re.MULTILINE)
    stages = {alias for _, alias in froms if alias}
    for image, _alias in froms:
        if image in stages or image in NAMED_PARTS:
            continue
        assert DIGEST.search(image), f"FROM {image}"
    for part in NAMED_PARTS:
        assert re.search(rf"^FROM {part} AS ", DOCKERFILE, re.MULTILINE), part
    # The pinned third-party images are the ones deploy/compose.yaml runs (PostgreSQL, Redis) and the web image's Node.
    compose = text("deploy/compose.yaml")
    for image in re.findall(r"^FROM (postgres:\S+|redis:\S+) AS", DOCKERFILE, re.MULTILINE):
        assert image in compose, image
    assert "node:22.23.5-trixie-slim@sha256:" in DOCKERFILE


def test_the_build_script_hands_in_the_parts_it_builds() -> None:
    script = text("infra/scripts/build-appliance.sh")
    for part in ("api", "web", "proxy"):
        assert f"--build-context hawk-{part}=docker-image://hawk-{part}:local" in script
    assert re.search(r"for part in api web proxy; do", script)
    result = subprocess.run(["bash", "-n", str(ROOT / "infra/scripts/build-appliance.sh")], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_s6_overlay_is_pinned_and_checked_before_it_is_unpacked() -> None:
    """NIST SSDF PW.4 (verified third-party components): a fixed version and each archive's SHA-256; no ADD."""

    fetch = text("infra/appliance/fetch-s6-overlay.py")
    version = re.search(r'^VERSION = "([0-9.]+)"$', fetch, re.MULTILINE).group(1)
    assert f"fetch-s6-overlay.py {version} " in DOCKERFILE
    for name in ("noarch", "x86_64", "aarch64"):
        assert re.search(rf'"{name}": "[0-9a-f]{{64}}"', fetch), name
    assert fetch.index("if digest != SHA256[name]") < fetch.index("extractall")
    assert not re.search(r"^ADD\s", DOCKERFILE, re.MULTILINE)
    assert not re.search(r"apt-get update\s*$", DOCKERFILE, re.MULTILINE)


def test_the_runtime_stage_supervises_with_s6_keeps_one_volume_and_has_a_health_check() -> None:
    """CIS 4.6 (HEALTHCHECK): healthy only when the API is ready and Caddy answers; one volume, /data."""

    runtime = stage("runtime")
    assert 'ENTRYPOINT ["/init"]' in runtime
    assert 'VOLUME ["/data"]' in runtime
    assert re.search(r"^EXPOSE 8443 8080$", runtime, re.MULTILINE)
    check = re.search(r"HEALTHCHECK .*\n\s+CMD (.+)", runtime).group(1)
    assert "/health/ready" in check and "8081" in check
    assert "HAWK_APPLIANCE=1" in runtime
    # PID 1 is root (s6 gives each service its own user); the services are checked below.
    assert re.findall(r"^USER\s+(\S+)", runtime, re.MULTILINE)[-1] == "root"
    # A failed start (init, migrate) stops the container, so its restart policy tries again; no wait limit.
    assert "S6_BEHAVIOUR_IF_STAGE2_FAILS=2" in runtime and "S6_CMD_WAIT_FOR_SERVICES_MAXTIME=0" in runtime


def test_the_application_reads_its_secrets_from_files_in_the_volume_and_no_secret_is_in_the_image() -> None:
    """CIS 4.10 (no secrets in images): *_FILE references only; nothing secret in ENV or ARG; secrets made at run time."""

    runtime = stage("runtime")
    for key in ("DATABASE_URL", "REDIS_URL", "CELERY_BROKER_URL", "CELERY_RESULT_BACKEND", "SECRET_KEY", "SECRET_KEY_LOCK_PEPPER",
                "CONNECTOR_SECRETS_KEY", "CONNECTOR_SECRETS_KDF_SALT", "ENFORCEMENT_PAYLOADS_KEY", "ONPREM_BUNDLE_SIGNING_SECRET"):
        assert f"{key}_FILE=/data/secrets/{key.lower()}" in runtime, key
    for name, value in re.findall(r"^(?:ENV )?\s*([A-Z][A-Z0-9_]*)=(\S*)", DOCKERFILE, re.MULTILINE):
        if re.search(r"PASSWORD|SECRET|TOKEN|API_KEY|PASS\b", name):
            assert value.startswith("/") or value in ("true", "false"), f"{name}={value}"
    assert not re.search(r"^ARG \S*(PASSWORD|SECRET|TOKEN|KEY)", DOCKERFILE, re.MULTILINE)
    for line in re.findall(r"^COPY .*$", DOCKERFILE, re.MULTILINE):
        assert not re.search(r"\.(pem|key|crt|pfx)\b|secrets", line), line
    ignore = text("infra/Dockerfile.appliance.dockerignore").splitlines()
    assert ignore[ignore.index("*") if "*" in ignore else 0] == "*", "the build sees only what it needs"
    for pattern in ("**/.env", "secrets", "**/*.pem", "**/*.key", "deploy/.env"):
        assert pattern in ignore, pattern


def test_settings_a_start_remembers_are_never_set_in_the_image() -> None:
    """A setting the Dockerfile set would count as given at every start and overwrite the one kept in the volume."""

    tool = load_tool()
    env_block = stage("runtime").split("ENV ", 1)[1].split("\n\n", 1)[0]
    names = set(re.findall(r"^\s*([A-Z][A-Z0-9_]+)=", env_block, re.MULTILINE)) | set(re.findall(r"^ENV ([A-Z][A-Z0-9_]+)=", env_block))
    assert names, "no ENV block found"
    assert not names & set(tool.REMEMBER), names & set(tool.REMEMBER)
    for first_start_only in ("ADMIN_EMAIL", "ADMIN_PASSWORD", "FIRST_ADMIN", "ACCEPT_TERMS", "ORGANISATION_NAME", "RESET_TWO_STEP"):
        assert first_start_only not in tool.REMEMBER


def test_every_user_has_a_fixed_uid_and_the_data_folders_belong_to_them() -> None:
    """CIS 4.1: fixed users, so the volume keeps its owners across images."""

    base = stage("base")
    for user, uid in UIDS.items():
        if user == "appuser":
            continue  # the api image's own (useradd --uid 1000 in infra/Dockerfile.api)
        assert re.search(rf"useradd [^\n]*--uid {uid} [^\n]*--shell /usr/sbin/nologin {user}\b", base), user
    assert "useradd --uid 1000" in text("infra/Dockerfile.api")
    tool = load_tool()
    owners = {str(path): owner for path, owner, _mode in tool.LAYOUT}
    assert owners["/data/postgres"] == (999, 999) and owners["/data/redis"] == (998, 998)
    assert owners["/data/hawk"] == (1000, 1000) and owners["/data/backups"] == (1000, 1000)
    assert owners["/data/proxy/caddy"] == (1002, 1002)
    # The API writes Caddy's configuration; Caddy reads it through the folder's group (setgid), nothing more.
    layout = {str(path): mode for path, _owner, mode in tool.LAYOUT}
    assert owners["/data/proxy/config"] == (1000, 1002) and layout["/data/proxy/config"] == 0o2750
    assert layout["/data/secrets"] == 0o711 and layout["/data/postgres"] == 0o700


# ---- The services ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(SERVICE_USERS))
def test_every_long_running_service_runs_as_its_own_non_root_user(name: str) -> None:
    """CIS 4.1 / 5.x: s6 starts each service as root only to drop to its user at once (s6-setuidgid), in exec."""

    run = (S6 / name / "run").read_text(encoding="utf-8")
    assert (S6 / name / "type").read_text().strip() == "longrun"
    assert re.search(rf"/command/s6-setuidgid {SERVICE_USERS[name]} ", run), name
    # The last command of the script is the service itself, under its user (nothing left running as root).
    command = run.split("\nexec ")[-1]
    assert "s6-setuidgid" in command, name
    assert (S6 / name / "run").stat().st_mode & 0o111, f"{name}/run is not executable"
    result = subprocess.run(["sh", "-n", str(S6 / name / "run")], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_the_start_order_is_init_then_the_database_then_the_migrations_then_the_application() -> None:
    def deps(name: str) -> set[str]:
        return {p.name for p in (S6 / name / "dependencies.d").iterdir()}

    assert deps("init") == {"base"}
    assert deps("postgres") == {"init"} and deps("redis") == {"init"}
    assert deps("migrate") == {"postgres", "redis"}
    for name in ("api", "worker", "beat"):
        assert deps(name) == {"migrate"}, name
    assert deps("web") == {"init"} and deps("proxy") == {"init"}
    for name in ("init", "migrate"):
        assert (S6 / name / "type").read_text().strip() == "oneshot"
        assert (S6 / name / "up").read_text().startswith("/command/with-contenv /usr/local/"), name
    bundle = {p.name for p in (S6 / "user" / "contents.d").iterdir()}
    assert bundle == set(SERVICE_USERS) | {"init", "migrate", "selfupdate"}
    assert deps("selfupdate") == {"init"}


def test_self_update_is_the_one_root_service_and_only_uses_the_engine_socket_through_the_allowlisted_client() -> None:
    """Self-update (app/services/updates/selfupdate.py): opt-in (only with the socket mounted at /run/hawk/engine.sock),
    run by root because it is the only process that may use the socket; the API never has it."""

    run = (S6 / "selfupdate" / "run").read_text(encoding="utf-8")
    assert (S6 / "selfupdate" / "type").read_text().strip() == "longrun"
    assert run.rstrip().endswith("exec /usr/local/bin/hawk-appliance self-update")
    assert (S6 / "selfupdate" / "run").stat().st_mode & 0o111
    assert subprocess.run(["sh", "-n", str(S6 / "selfupdate" / "run")], capture_output=True, text=True).returncode == 0
    tool = load_tool()
    assert tool.ENGINE_SOCKET == "/run/hawk/engine.sock" and tool.UPDATER == Path("/data/updater")
    source = TOOL.read_text(encoding="utf-8")
    # The engine is only ever reached through EngineClient (its allowlist), never with a raw socket or a CLI.
    assert "from app.services.updates.engine import EngineClient" in source
    assert "AF_UNIX" not in source and "docker.sock" not in source and '"docker"' not in source and '"podman"' not in source
    for command in ('"self-update"', '"self-replace"', '"commands"'):
        assert command in source, command
    # No other service reaches the socket: each drops to its own user (above), and none names it.
    for name in SERVICE_USERS:
        assert "engine.sock" not in (S6 / name / "run").read_text(), name


def test_the_settings_every_process_gets_are_read_back_as_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool = load_tool()
    env_file = tmp_path / "appliance.env"
    monkeypatch.setattr(tool, "APP_ENV", env_file)
    env_file.write_text("# header\nexport UPDATE_IMAGE=ghcr.io/cxsmtp/hk\nexport HAWK_HOST='a b'\nexport TOKEN='x'\\''y'\n", encoding="utf-8")
    assert tool.read_app_env() == {"UPDATE_IMAGE": "ghcr.io/cxsmtp/hk", "HAWK_HOST": "a b", "TOKEN": "x'y"}


def test_postgres_stops_with_a_fast_shutdown_and_listens_inside_the_container_only() -> None:
    """CIS PostgreSQL: SCRAM-SHA-256 only, no trust or md5, the connection log; only 127.0.0.1 and its socket."""

    assert (S6 / "postgres" / "down-signal").read_text().strip() == "SIGINT"
    run = (S6 / "postgres" / "run").read_text(encoding="utf-8")
    for setting in ("listen_addresses=127.0.0.1", "unix_socket_directories=/run/postgresql", "password_encryption=scram-sha-256",
                    "log_connections=on", "log_disconnections=on", "log_statement=ddl"):
        assert setting in run, setting
    hba = [line.split() for line in text("infra/appliance/rootfs/usr/local/lib/hawk-appliance/pg_hba.conf").splitlines() if line.strip() and not line.startswith("#")]
    assert hba == [["local", "all", "all", "scram-sha-256"], ["host", "all", "all", "127.0.0.1/32", "scram-sha-256"]]
    tool = (TOOL).read_text(encoding="utf-8")
    assert "--auth-local=scram-sha-256" in tool and "--auth-host=scram-sha-256" in tool
    # initdb needs the sample configuration, which the postgres image keeps one folder up (edited to listen on every
    # address): it is put back in its folder, listening nowhere until the command line says 127.0.0.1.
    assert "COPY --from=postgres /usr/share/postgresql/postgresql.conf.sample" in DOCKERFILE
    assert '! grep -q "^listen_addresses" /usr/share/postgresql/16/postgresql.conf.sample' in DOCKERFILE


def test_redis_has_a_password_listens_on_loopback_and_has_no_dangerous_commands() -> None:
    tool = load_tool()
    source = TOOL.read_text(encoding="utf-8")
    for line in ('"bind 127.0.0.1"', '"protected-mode yes"', '"appendonly yes"', 'f"requirepass {password}"'):
        assert line in source, line
    for command in ("FLUSHALL", "FLUSHDB", "CONFIG", "DEBUG", "KEYS"):
        assert f"'rename-command {command} \"\"'" in source, command
    assert tool.REDIS_CONF.parent == Path("/run/redis")
    run = (S6 / "redis" / "run").read_text(encoding="utf-8")
    assert "/run/redis/redis.conf" in run and "requirepass" not in run


def test_the_api_and_the_console_answer_on_loopback_only_and_caddy_is_the_one_door() -> None:
    assert "--host 127.0.0.1 --port 8000" in (S6 / "api" / "run").read_text()
    assert "--forwarded-allow-ips 127.0.0.1" in (S6 / "api" / "run").read_text()
    assert "--hostname 127.0.0.1 --port 3000" in (S6 / "web" / "run").read_text()
    runtime = stage("runtime")
    assert "HAWK_PROXY_API_UPSTREAM=127.0.0.1:8000" in runtime and "HAWK_PROXY_WEB_UPSTREAM=127.0.0.1:3000" in runtime
    assert "HAWK_PROXY_DIR=/data/proxy/config" in runtime and "/data/proxy/config/Caddyfile" in (S6 / "proxy" / "run").read_text()
    # Only the api service makes the first administrator (FIRST_RUN_ACCESS), as in deploy/compose.yaml.
    for name in SERVICE_USERS:
        assert ("FIRST_RUN_ACCESS=true" in (S6 / name / "run").read_text()) == (name == "api"), name


def test_the_helper_scripts_parse() -> None:
    for path in ("usr/local/bin/hawk", "usr/local/lib/hawk-appliance/migrate"):
        result = subprocess.run(["sh", "-n", str(ROOTFS / path)], capture_output=True, text=True)
        assert result.returncode == 0, f"{path}: {result.stderr}"
    compile(TOOL.read_text(encoding="utf-8"), str(TOOL), "exec")
    assert "exec /command/s6-setuidgid appuser python -m app.cli.prestart" in (ROOTFS / "usr/local/lib/hawk-appliance/migrate").read_text()


# ---- hawk-appliance init: settings and secrets --------------------------------------------------------------------------


def test_the_proxy_folder_keeps_its_set_group_id_bit_without_cap_fsetid() -> None:
    """compose.yaml drops CAP_FSETID: a set-group-ID bit given by root to a folder of another group would be dropped
    silently and the proxy could not read the certificate's key. The mode is set while root owns the folder."""

    tool = load_tool()
    source = TOOL.read_text(encoding="utf-8")
    own = source.split("def own(", 1)[1].split("\ndef ", 1)[0]
    assert own.index("os.chown(path, 0, 0") < own.index("os.chmod(path, mode)") < own.index("os.chown(path, *owner")
    assert (tool.PROXY_CONFIG, (1000, 1002), 0o2750) in tool.LAYOUT
    assert "os.chown(item, APP[0], PROXY[1]" in source
    assert tool.label("0.3.22") == "HK-00.03.22" and tool.label("") == "?"


def test_the_addresses_follow_hawk_host_and_the_published_port() -> None:
    tool = load_tool()
    env = tool.environment({"HAWK_HOST": "hawk.example.com"})
    assert env["WEB_ORIGIN"] == "https://hawk.example.com" and env["API_BASE_URL"] == "https://hawk.example.com/api"
    assert env["CORS_ORIGINS"] == "https://hawk.example.com" and env["HTTPS_PUBLIC_PORT"] == "443" and env["HTTP_REDIRECT_PORT"] == "80"
    assert env["TRUSTED_HOSTS"].split(",")[0] == "hawk.example.com" and "api" in env["TRUSTED_HOSTS"].split(",")
    assert env["DEPLOYMENT_ID"] == "hawk" and env["LOG_FORMAT"] == "json"
    other = tool.environment({"HAWK_HOST": "10.0.0.5", "PORT": "8443"})
    assert other["WEB_ORIGIN"] == "https://10.0.0.5:8443"
    public = tool.environment({"PUBLIC_URL": "https://hawk.example.com/"})
    assert public["WEB_ORIGIN"] == "https://hawk.example.com"
    assert tool.environment({})["WEB_ORIGIN"] == "https://localhost"


def test_settings_given_once_are_kept_in_the_volume_and_given_again_replace_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool = load_tool()
    monkeypatch.setattr(tool, "SETTINGS", tmp_path / "settings.json")
    for name in tool.REMEMBER:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HAWK_HOST", "hawk.example.com")
    monkeypatch.setenv("TZ", "Asia/Dubai")
    monkeypatch.setenv("ADMIN_PASSWORD", "never-kept-Password-123!")
    assert tool.settings() == {"HAWK_HOST": "hawk.example.com", "TZ": "Asia/Dubai"}
    saved = json.loads((tmp_path / "settings.json").read_text())
    assert saved == {"HAWK_HOST": "hawk.example.com", "TZ": "Asia/Dubai"}
    assert (tmp_path / "settings.json").stat().st_mode & 0o777 == 0o600
    # The next start, made again with no -e at all: the same settings.
    monkeypatch.delenv("HAWK_HOST")
    monkeypatch.delenv("TZ")
    assert tool.settings() == {"HAWK_HOST": "hawk.example.com", "TZ": "Asia/Dubai"}
    # Given again: replaced; given empty: cleared.
    monkeypatch.setenv("HAWK_HOST", "ai.example.com")
    monkeypatch.setenv("TZ", "")
    assert tool.settings() == {"HAWK_HOST": "ai.example.com"}


def test_secrets_are_made_once_with_their_owner_and_never_made_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool = load_tool()
    monkeypatch.setattr(tool, "SECRETS", tmp_path)
    owners: dict[str, tuple[int, int]] = {}
    monkeypatch.setattr(tool, "own", lambda path, owner, mode: (owners.__setitem__(Path(path).name, owner), Path(path).chmod(mode)))
    assert tool.make_secrets() == 12
    first = {p.name: p.read_text() for p in tmp_path.iterdir()}
    assert tool.make_secrets() == 0
    assert {p.name: p.read_text() for p in tmp_path.iterdir()} == first
    assert owners["postgres_password"] == (999, 999) and owners["redis_password"] == (998, 998)
    for name in ("database_url", "redis_url", "celery_broker_url", "celery_result_backend", *tool.APP_KEYS):
        assert owners[name] == (1000, 1000), name
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o600, name
    assert first["database_url"] == f"postgresql+psycopg2://hawk:{first['postgres_password']}@127.0.0.1:5432/hawk"
    assert first["redis_url"].endswith("@127.0.0.1:6379/0")
    assert all(len(first[name]) == 64 for name in tool.APP_KEYS)


# ---- deploy/appliance/compose.yaml ---------------------------------------------------------------------------------------


COMPOSE = yaml.safe_load(text("deploy/appliance/compose.yaml"))


def test_the_compose_file_is_the_same_one_container_on_the_same_volume() -> None:
    assert list(COMPOSE["services"]) == ["hawk-ai"]
    service = COMPOSE["services"]["hawk-ai"]
    assert service["image"] == "${HAWK_APPLIANCE_IMAGE:-ghcr.io/cxsmtp/hk-appliance:latest}"
    assert service["container_name"] == "hawk-ai" and service["restart"] == "unless-stopped"
    assert service["volumes"] == ["hawk-ai:/data"] and COMPOSE["volumes"]["hawk-ai"]["name"] == "hawk-ai"
    assert [p.rsplit(":", 1)[1] for p in service["ports"]] == ["8443", "8080"]
    # Settings are passed on only when set (a name with no value): an empty one would clear what the volume keeps.
    assert all("=" not in item for item in service["environment"]), service["environment"]
    assert "HAWK_HOST" in service["environment"]


def test_the_compose_file_keeps_only_the_capabilities_s6_needs_read_only_and_no_new_privileges() -> None:
    """CIS 5.3 (capabilities: only what PID 1 needs to give each service its user), 5.13 (read-only), 5.25."""

    service = COMPOSE["services"]["hawk-ai"]
    assert service["cap_drop"] == ["ALL"]
    assert set(service["cap_add"]) == {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["read_only"] is True and {t.split(":")[0] for t in service["tmpfs"]} == {"/run", "/tmp"}
    assert service.get("privileged") is not True and service.get("network_mode") != "host"
    assert int(service["pids_limit"]) > 0 and service["stop_grace_period"] == "60s"


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")
def test_the_compose_file_is_valid_for_docker_compose(tmp_path: Path) -> None:
    result = subprocess.run(
        ["docker", "compose", "-f", str(ROOT / "deploy/appliance/compose.yaml"), "config", "--quiet"],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(tmp_path)},
    )
    if "docker: 'compose' is not a docker command" in result.stderr:
        pytest.skip("the compose plugin is not installed")
    assert result.returncode == 0, result.stderr


# ---- The release ---------------------------------------------------------------------------------------------------------


def test_the_release_smoke_tests_scans_publishes_and_signs_the_appliance() -> None:
    release = yaml.safe_load(text(".github/workflows/release.yml"))
    jobs = release["jobs"]
    assert "appliance-smoke" in jobs["publish"]["needs"]
    smoke = jobs["appliance-smoke"]["steps"]
    source = "\n".join(str(step.get("run", "")) for step in smoke)
    assert "infra/scripts/build-appliance.sh" in source
    for check in ("/api/health/ready", "https://localhost:8443/login", "First start: an administrator was created", "docker restart",
                  "Users already set up in this database", "integrity.py check /", "database system is shut down"):
        assert check in source, check
    scan = next(step for step in smoke if step.get("name") == "The image has no fixable High or Critical vulnerability")
    assert "--config .grype.yaml" in scan["run"] and "continue-on-error" not in scan
    entries = {entry["image"]: entry for entry in jobs["publish"]["strategy"]["matrix"]["include"]}
    assert entries["appliance"]["dockerfile"] == "infra/Dockerfile.appliance" and entries["appliance"]["manifest"] == "/integrity.json"
    publish = jobs["publish"]["steps"]
    build = next(step for step in publish if step.get("id") == "build")
    assert build["with"]["build-contexts"] == "${{ steps.parts.outputs.contexts }}"
    parts = next(step for step in publish if step.get("id") == "parts")
    assert parts["if"] == "matrix.image == 'appliance'" and "docker-image://$prefix-$part@$digest" in parts["run"]
    # Signed and given SBOMs like every published image (the same steps, for every leg of the matrix).
    names = [step.get("name", "") for step in publish]
    assert "Sign the file list" in names and "Sign the image" in names and "SBOM of the image, for amd64 and arm64" in names


def test_every_debian_package_the_appliance_installs_is_pinned_to_a_version() -> None:
    installs = re.findall(r"apt-get install -y --no-install-recommends ([^\\&\n]+)", DOCKERFILE)
    assert installs
    for line in installs:
        for package in line.split():
            assert "=" in package, f"{package} has no version (pin it, as Dockerfile.api does)"


def test_nothing_in_the_container_writes_python_caches_beside_the_code() -> None:
    """The integrity check lists every file the release built: a __pycache__/*.pyc written at run time showed up as
    "6 added" (0.3.52, from the self-update service, which runs as root). Neither the image's Python nor the
    self-update script (isolated with -I, which ignores PYTHON* variables) writes them."""

    dockerfile = (ROOT / "infra/Dockerfile.appliance").read_text(encoding="utf-8")
    assert re.search(r"^\s*PYTHONDONTWRITEBYTECODE=1 \\$", dockerfile, re.M)
    shebang = (ROOT / "infra/appliance/rootfs/usr/local/bin/hawk-appliance").read_text(encoding="utf-8").splitlines()[0]
    assert shebang == "#!/usr/local/bin/python3 -IB"
