"""The install options under deploy/ (deploy/INSTALL-OPTIONS.txt) keep the same hardening as the one-machine install
(infra/tests/test_deploy_hardening.py): non-root, read-only, no capabilities and no privilege escalation in every
Kubernetes container; PostgreSQL and Redis reachable from Hawk AI's pods only; HTTPS only; no password, key or token in
any file; and on each cloud, no SSH from the internet, encrypted disks, IMDSv2 and private databases.

    python -m pytest infra/tests/test_deploy_options.py
    python infra/tests/test_deploy_options.py --write-quadlet <dir>     (the Quadlet unit, for podman's quadlet -dryrun)
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy/helm/hawk-ai"
CLOUD_INIT = ROOT / "deploy/cloud-init/hawk-appliance.yaml"
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
BASE = ["--set", "host=hawk.example.com", "--set", "ingress.tls.secretName=hawk-tls"]
SHAPES = {
    "bundled": BASE,
    "managed": BASE + ["--set", "postgresql.bundled=false", "--set", "redis.bundled=false", "--set", "externalConnections.existingSecret=conn"],
    "one-node": BASE + ["--set", "persistence.accessMode=ReadWriteOnce", "--set", "colocate=true"],
}


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


# ---- Helm ------------------------------------------------------------------------------------------------------------


def helm() -> str:
    found = os.environ.get("HELM") or shutil.which("helm")
    if not found:
        pytest.skip("helm is not installed (the deploy-options workflow installs it)")
    return found


def render(*args: str) -> list[dict]:
    out = subprocess.run([helm(), "template", "hawk", str(CHART), *args], check=True, capture_output=True, text=True).stdout
    return [doc for doc in yaml.safe_load_all(out) if doc]


def pod_specs(docs: list[dict]):
    for doc in docs:
        if doc["kind"] in {"Deployment", "StatefulSet"}:
            yield doc["metadata"]["name"], doc["spec"]["template"]["spec"]
        elif doc["kind"] == "Job":
            yield doc["metadata"]["name"], doc["spec"]["template"]["spec"]


@pytest.mark.parametrize("shape", list(SHAPES))
def test_every_container_is_non_root_read_only_without_capabilities(shape: str) -> None:
    """CIS Kubernetes 5.2 (Pod Security Standards, restricted): non-root, no privilege escalation, capabilities dropped,
    seccomp RuntimeDefault, read-only root file system, memory limits; no host namespaces or host paths."""

    specs = list(pod_specs(render(*SHAPES[shape])))
    assert specs
    for name, spec in specs:
        assert spec["securityContext"]["runAsNonRoot"] is True, name
        assert spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault", name
        assert spec.get("automountServiceAccountToken") is False, name
        assert not spec.get("hostNetwork") and not spec.get("hostPID") and not spec.get("hostIPC"), name
        assert all("hostPath" not in volume for volume in spec.get("volumes", [])), name
        for container in spec.get("initContainers", []) + spec["containers"]:
            context = container["securityContext"]
            assert context["allowPrivilegeEscalation"] is False, (name, container["name"])
            assert context["readOnlyRootFilesystem"] is True, (name, container["name"])
            assert context["capabilities"]["drop"] == ["ALL"], (name, container["name"])
            assert "add" not in context["capabilities"], (name, container["name"])
            assert container["resources"]["limits"]["memory"], (name, container["name"])


def test_third_party_images_are_pinned_by_digest_and_hawk_images_by_version() -> None:
    for name, spec in pod_specs(render(*SHAPES["bundled"])):
        for container in spec.get("initContainers", []) + spec["containers"]:
            image = container["image"]
            if image.startswith("ghcr.io/cxsmtp/hk-"):
                assert re.search(r":\d+\.\d+\.\d+$", image), image
            else:
                assert DIGEST.search(image), image


def test_postgres_and_redis_are_reachable_from_hawk_pods_only_and_reach_nothing() -> None:
    policies = {doc["metadata"]["name"]: doc for doc in render(*SHAPES["bundled"]) if doc["kind"] == "NetworkPolicy"}
    for component in ("postgres", "redis"):
        policy = policies[f"hawk-hawk-ai-{component}"]
        assert policy["spec"]["egress"] == []
        (rule,) = policy["spec"]["ingress"]
        assert rule["from"] == [{"podSelector": {"matchLabels": {"app.kubernetes.io/instance": "hawk", "hawk.cyquake.com/shares-data": "true"}}}]
    assert "hawk-hawk-ai-default-deny" in policies
    for component in ("api", "web"):
        (rule,) = policies[f"hawk-hawk-ai-{component}"]["spec"]["ingress"]
        assert rule["from"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "proxy"


def test_only_https_is_served_and_the_api_believes_forwarded_headers_from_private_addresses_only() -> None:
    docs = render(*SHAPES["bundled"])
    (ingress,) = [doc for doc in docs if doc["kind"] == "Ingress"]
    assert ingress["spec"]["tls"][0]["hosts"] == ["hawk.example.com"]
    caddyfile = next(doc for doc in docs if doc["kind"] == "ConfigMap" and doc["metadata"]["name"].endswith("-proxy"))["data"]["Caddyfile"]
    assert "trusted_proxies static private_ranges" in caddyfile
    assert "Strict-Transport-Security" in caddyfile
    env = next(doc for doc in docs if doc["kind"] == "ConfigMap" and doc["metadata"]["name"].endswith("-env"))["data"]
    assert env["WEB_ORIGIN"] == "https://hawk.example.com"
    assert env["TRUSTED_HOSTS"].split(",")[0] == "hawk.example.com"
    assert "*" not in env["CORS_ORIGINS"]
    with pytest.raises(subprocess.CalledProcessError):
        render("--set", "host=hawk.example.com")  # no certificate: refused


def test_generated_secrets_are_kept_on_uninstall_and_never_in_values() -> None:
    docs = render(*SHAPES["bundled"])
    secrets = [doc for doc in docs if doc["kind"] == "Secret"]
    assert {doc["metadata"]["name"] for doc in secrets} == {"hawk-hawk-ai-app", "hawk-hawk-ai-connections"}
    for doc in secrets:
        assert doc["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    values = text("deploy/helm/hawk-ai/values.yaml")
    assert not re.search(r"(?i)(password|secret_key|token)\s*:\s*\S{8,}", values)
    # Two renders make different keys: nothing is a fixed default.
    again = [doc for doc in render(*SHAPES["bundled"]) if doc["kind"] == "Secret"]
    assert secrets[0]["data"] != again[0]["data"]


def test_beat_runs_once_and_the_migration_runs_in_one_job() -> None:
    docs = render(*SHAPES["bundled"])
    beat = next(doc for doc in docs if doc["kind"] == "Deployment" and doc["metadata"]["name"].endswith("-beat"))
    assert beat["spec"]["replicas"] == 1 and beat["spec"]["strategy"]["type"] == "Recreate"
    jobs = [doc for doc in docs if doc["kind"] == "Job"]
    assert [job["spec"]["template"]["spec"]["containers"][0]["command"] for job in jobs] == [["python", "-m", "app.cli.prestart"]]
    for doc in docs:
        if doc["kind"] == "Deployment" and doc["metadata"]["name"].rsplit("-", 1)[-1] in {"api", "worker", "beat"}:
            assert doc["spec"]["template"]["spec"]["initContainers"][0]["command"][-1].endswith("wait_for_schema.py")


# ---- Virtual machines (cloud-init, Azure, AWS, Google Cloud) ---------------------------------------------------------


def quadlet() -> str:
    data = yaml.safe_load(CLOUD_INIT.read_text(encoding="utf-8"))
    return next(f["content"] for f in data["write_files"] if f["path"].endswith(".container"))


def test_cloud_init_runs_the_appliance_hardened_and_holds_no_secret() -> None:
    content = CLOUD_INIT.read_text(encoding="utf-8")
    unit = quadlet()
    assert "DropCapability=ALL" in unit and "NoNewPrivileges=true" in unit and "ReadOnly=true" in unit
    assert set(re.findall(r"AddCapability=(.*)", unit)[0].split()) == {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}
    assert set(re.findall(r"@@[A-Z_]+@@", content)) == {"@@HAWK_HOST@@", "@@HAWK_IMAGE@@", "@@DATA_DEVICE@@"}
    assert not re.search(r"(?i)(password|token|secret)\s*[=:]\s*\S", content.split("# No password")[0].split("write_files")[-1])
    # A disk with a file system is never formatted.
    assert 'blkid "$dev" >/dev/null 2>&1 || mkfs.ext4' in content


def test_azure_vm_has_no_password_no_ssh_from_the_internet_and_trusted_launch() -> None:
    bicep = text("deploy/azure/vm.bicep")
    assert "disablePasswordAuthentication: true" in bicep
    assert "destinationPortRange: '22'" not in bicep
    assert {m for m in re.findall(r"destinationPortRange: '(\d+)'", bicep)} == {"443", "80"}
    assert "securityType: 'TrustedLaunch'" in bicep and "secureBootEnabled: true" in bicep
    assert "deleteOption: 'Detach'" in bicep  # the data disk outlives the VM


def test_azure_aks_keeps_data_private_and_tls_only() -> None:
    bicep = text("deploy/azure/aks.bicep")
    assert bicep.count("publicNetworkAccess: 'Disabled'") == 2  # PostgreSQL and Redis
    assert "enableNonSslPort: false" in bicep and "minimumTlsVersion: '1.2'" in bicep
    assert "disableLocalAccounts: true" in bicep and "enableAzureRBAC: true" in bicep
    assert "networkPolicy: 'cilium'" in bicep
    assert "enablePurgeProtection: true" in bicep
    assert re.search(r"@secure\(\)\s*@minLength\(32\)\s*param postgresAdminPassword string\n", bicep)
    assert "output" not in "\n".join(line for line in bicep.splitlines() if "Password" in line or "listKeys" in line)


def has(tf: str, key: str, value: str) -> bool:
    """key = value in Terraform, whatever terraform fmt's alignment."""

    return re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*{re.escape(value)}\s*(#.*)?$", tf) is not None


def test_aws_imdsv2_encryption_and_private_data() -> None:
    appliance = text("deploy/aws/appliance/main.tf")
    eks = text("deploy/aws/eks/main.tf")
    for tf in (appliance, eks):
        assert has(tf, "http_tokens", '"required"')
        assert has(tf, "http_put_response_hop_limit", "1")
        assert has(tf, "encrypted", "true")
        assert not has(tf, "from_port", "22") and "key_name" not in tf
    assert has(eks, "publicly_accessible", "false")
    assert has(eks, "storage_encrypted", "true")
    assert '"rds.force_ssl"' in eks
    assert has(eks, "transit_encryption_enabled", "true") and has(eks, "at_rest_encryption_enabled", "true")
    assert has(eks, "resources", '["secrets"]')  # Kubernetes Secrets encrypted with KMS
    assert has(eks, "special", "false")  # generated passwords are URL-safe


def test_gcp_ssh_through_iap_only_and_private_data() -> None:
    appliance = text("deploy/gcp/appliance/main.tf")
    gke = text("deploy/gcp/gke/main.tf")
    assert has(appliance, "source_ranges", '["35.235.240.0/20"]') and has(appliance, "ports", '["22"]')
    assert has(appliance, "ports", '["443", "80"]')
    assert has(appliance, "enable_secure_boot", "true") and has(appliance, "enable-oslogin", '"TRUE"')
    assert has(gke, "ipv4_enabled", "false") and has(gke, "ssl_mode", '"ENCRYPTED_ONLY"')
    assert has(gke, "transit_encryption_mode", '"SERVER_AUTHENTICATION"') and has(gke, "auth_enabled", "true")
    assert has(gke, "enable_private_nodes", "true")


def test_terraform_state_is_never_committed() -> None:
    ignored = text(".gitignore")
    assert "*.tfstate" in ignored and ".terraform/" in ignored


# ---- infra/scripts/wait_for_schema.py --------------------------------------------------------------------------------


def _wait_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("wait_for_schema", ROOT / "infra/scripts/wait_for_schema.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_wait_for_schema_returns_once_the_database_is_at_head(capsys) -> None:
    module = _wait_module()
    answers = iter([RuntimeError("down"), set(), {"0137"}, {"0138"}])

    def read():
        value = next(answers)
        if isinstance(value, Exception):
            raise value
        return value

    now = [0.0]
    assert module.main(read_current=read, read_heads=lambda: {"0138"}, sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0]) == 0
    assert "at 0138" in capsys.readouterr().out


def test_wait_for_schema_gives_up_after_its_budget(monkeypatch) -> None:
    module = _wait_module()
    monkeypatch.setenv("HAWK_SCHEMA_WAIT_SECONDS", "30")
    now = [0.0]
    assert module.main(read_current=lambda: {"0137"}, read_heads=lambda: {"0138"}, sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0]) == 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--write-quadlet":
        out = Path(sys.argv[2])
        out.mkdir(parents=True, exist_ok=True)
        unit = quadlet().replace("@@HAWK_IMAGE@@", "ghcr.io/cxsmtp/hk-appliance:0.0.0").replace("@@HAWK_HOST@@", "hawk.example.com")
        (out / "hawk-ai.container").write_text(unit, encoding="utf-8")
    else:
        raise SystemExit(__doc__)
