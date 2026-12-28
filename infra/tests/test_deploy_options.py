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
    # The visitor's address: X-Forwarded-For believed only from the listed proxies, read from the right, and replaced
    # (not appended to) on the way to the API, which itself believes only the proxy's network.
    assert "trusted_proxies static 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7" in caddyfile
    assert "trusted_proxies_strict" in caddyfile and "client_ip_headers X-Forwarded-For" in caddyfile
    assert caddyfile.count("reverse_proxy") == caddyfile.count("header_up X-Forwarded-For {client_ip}") > 0
    api = next(doc for doc in docs if doc["kind"] == "Deployment" and doc["metadata"]["name"].endswith("-api"))
    command = api["spec"]["template"]["spec"]["containers"][0]["command"]
    allowed = command[command.index("--forwarded-allow-ips") + 1]
    assert "*" not in allowed and allowed.split(",")[0] == "10.0.0.0/8"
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


def caddyfile_of(docs: list[dict]) -> str:
    return next(doc for doc in docs if doc["kind"] == "ConfigMap" and doc["metadata"]["name"].endswith("-proxy"))["data"]["Caddyfile"]


def deployment(docs: list[dict], suffix: str) -> dict:
    return next(doc for doc in docs if doc["kind"] in {"Deployment", "StatefulSet"} and doc["metadata"]["name"].endswith(suffix))


def test_trusted_proxies_can_be_emptied_and_the_proxy_restarts_when_its_caddyfile_changes() -> None:
    default = render(*SHAPES["bundled"])
    narrowed = render(*SHAPES["bundled"], "--set", "proxy.trustedProxies={10.244.0.0/16}")
    nobody = render(*SHAPES["bundled"], "--set", "proxy.trustedProxies=null")
    assert re.search(r"trusted_proxies static 10\.244\.0\.0/16\s*\n", caddyfile_of(narrowed))
    assert "trusted_proxies" not in caddyfile_of(nobody)  # no proxy believed: the TCP peer is the visitor
    assert "header_up X-Forwarded-For {client_ip}" in caddyfile_of(nobody)
    checksums = {deployment(docs, "-proxy")["spec"]["template"]["metadata"]["annotations"]["checksum/caddyfile"] for docs in (default, narrowed, nobody)}
    assert len(checksums) == 3


def test_the_proxy_is_ready_on_its_serving_port_and_keeps_the_visitor_address_on_a_load_balancer() -> None:
    docs = render(*SHAPES["bundled"], "--set", "proxyService.type=LoadBalancer")
    proxy = deployment(docs, "-proxy")["spec"]["template"]["spec"]["containers"][0]
    assert proxy["readinessProbe"]["httpGet"] == {"path": "/.hawk/healthz", "port": "http"}
    assert "handle /.hawk/healthz" in caddyfile_of(docs)
    service = next(doc for doc in docs if doc["kind"] == "Service" and doc["metadata"]["name"].endswith("-proxy"))
    assert service["spec"]["type"] == "LoadBalancer" and service["spec"]["externalTrafficPolicy"] == "Local"


def test_load_balancer_ranges_reach_the_proxy_only_and_no_pod_reaches_instance_metadata() -> None:
    docs = render(*SHAPES["bundled"], "--set", "networkPolicy.ingressFromCIDRs={130.211.0.0/22,35.191.0.0/16}")
    policies = {doc["metadata"]["name"]: doc for doc in docs if doc["kind"] == "NetworkPolicy"}
    sources = [peer for rule in policies["hawk-hawk-ai-proxy"]["spec"]["ingress"] for peer in rule["from"]]
    assert {"ipBlock": {"cidr": "130.211.0.0/22"}} in sources and {"ipBlock": {"cidr": "35.191.0.0/16"}} in sources
    for name in ("hawk-hawk-ai-api", "hawk-hawk-ai-web", "hawk-hawk-ai-postgres", "hawk-hawk-ai-redis"):
        assert "ipBlock" not in str(policies[name]["spec"].get("ingress"))
    metadata = policies["hawk-hawk-ai-no-metadata"]["spec"]
    assert metadata["podSelector"]["matchLabels"]["app.kubernetes.io/instance"] == "hawk" and metadata["policyTypes"] == ["Egress"]
    blocks = [peer["ipBlock"] for rule in metadata["egress"] for peer in rule["to"] if "ipBlock" in peer]
    assert {"cidr": "0.0.0.0/0", "except": ["169.254.169.254/32"]} in blocks
    assert {"cidr": "::/0", "except": ["fd00:ec2::254/128"]} in blocks


def test_every_pod_runs_as_the_release_service_account_without_a_token() -> None:
    docs = render(*SHAPES["bundled"], "--set", "serviceAccount.annotations.azure\\.workload\\.identity/client-id=x")
    (account,) = [doc for doc in docs if doc["kind"] == "ServiceAccount"]
    assert account["metadata"]["name"] == "hawk-hawk-ai" and account["automountServiceAccountToken"] is False
    assert account["metadata"]["annotations"] == {"azure.workload.identity/client-id": "x"}
    for name, spec in pod_specs(docs):
        assert spec["serviceAccountName"] == "hawk-hawk-ai", name


@pytest.mark.parametrize("host", ["Hawk.Example.com", "hawk", "a b.example.com", "hawk.example.com\"x", "-hawk.example.com", "hawk.example.com/x"])
def test_a_host_that_is_not_a_dns_name_is_refused(host: str) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        render("--set-string", f"host={host}", "--set", "ingress.tls.secretName=hawk-tls")


def test_restore_stops_the_application_and_restores_in_the_migrate_job() -> None:
    docs = render(*SHAPES["bundled"], "--set", "restore.file=/backups/x.hkbackup")
    for suffix in ("-api", "-worker", "-beat"):
        assert deployment(docs, suffix)["spec"]["replicas"] == 0, suffix
    assert deployment(docs, "-web")["spec"]["replicas"] >= 1
    (job,) = [doc for doc in docs if doc["kind"] == "Job"]
    (restore,) = job["spec"]["template"]["spec"]["initContainers"]
    assert restore["command"] == ["python", "-m", "app.cli.restore", "/backups/x.hkbackup", "--yes"]
    assert job["spec"]["template"]["spec"]["containers"][0]["command"] == ["python", "-m", "app.cli.prestart"]
    normal = render(*SHAPES["bundled"])
    assert deployment(normal, "-api")["spec"]["replicas"] == 2 and deployment(normal, "-beat")["spec"]["replicas"] == 1
    assert "roll forward" in text("deploy/helm/hawk-ai/values.yaml").lower() or "forward only" in text("deploy/helm/hawk-ai/values.yaml").lower()


def test_shared_volume_permissions_fix_is_opt_in_and_minimal() -> None:
    assert not [c for _, spec in pod_specs(render(*SHAPES["bundled"])) for c in spec.get("initContainers", []) if c["name"] == "fix-permissions"]
    docs = render(*SHAPES["bundled"], "--set", "fixSharedVolumePermissions=true")
    fixes = [c for _, spec in pod_specs(docs) for c in spec.get("initContainers", []) if c["name"] == "fix-permissions"]
    assert fixes
    for container in fixes:
        context = container["securityContext"]
        assert context["capabilities"] == {"drop": ["ALL"], "add": ["CHOWN", "FOWNER"]}
        assert context["allowPrivilegeEscalation"] is False and context["readOnlyRootFilesystem"] is True


def test_scheduling_applies_to_every_pod_and_colocate_keeps_the_users_affinity() -> None:
    docs = render(
        *SHAPES["one-node"],
        "--set", "tolerations[0].key=dedicated", "--set", "tolerations[0].operator=Exists",
        "--set", "nodeSelector.pool=hawk",
        "--set", "affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key=zone",
        "--set", "affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].operator=Exists",
    )
    for name, spec in pod_specs(docs):
        if name.endswith("-migrate"):
            continue
        assert spec["tolerations"] == [{"key": "dedicated", "operator": "Exists"}], name
        assert spec["nodeSelector"] == {"pool": "hawk"}, name
        assert "nodeAffinity" in spec["affinity"], name
    for suffix in ("-api", "-worker", "-beat"):
        assert deployment(docs, suffix)["spec"]["template"]["spec"]["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"], suffix


def test_redis_password_is_in_a_file_never_on_the_command_line() -> None:
    import base64

    docs = render(*SHAPES["bundled"])
    redis = deployment(docs, "-redis")["spec"]["template"]["spec"]
    container = redis["containers"][0]
    assert container["args"] == ["/etc/hawk-redis/redis.conf"]
    assert "REDIS_PASSWORD" not in str(container.get("command", "")) + str(container["args"])
    assert "requirepass" not in str(container.get("command", "")) + str(container["args"])
    (volume,) = [v for v in redis["volumes"] if v["name"] == "redis-conf"]
    assert volume["secret"]["items"] == [{"key": "redis.conf", "path": "redis.conf"}]
    secret = next(doc for doc in docs if doc["kind"] == "Secret" and doc["metadata"]["name"].endswith("-connections"))
    conf = base64.b64decode(secret["data"]["redis.conf"]).decode()
    password = base64.b64decode(secret["data"]["redis_password"]).decode()
    assert f"requirepass {password}\n" in conf and 'rename-command FLUSHALL ""' in conf


def test_the_first_administrator_password_never_goes_to_the_cluster_log() -> None:
    env = next(doc for doc in render(*SHAPES["bundled"]) if doc["kind"] == "ConfigMap" and doc["metadata"]["name"].endswith("-env"))["data"]
    assert env["FIRST_ADMIN_PASSWORD_IN_LOG"] == "false"
    for path in ("deploy/helm/hawk-ai/templates/NOTES.txt", "deploy/helm/hawk-ai/README.txt", "deploy/aws/README.txt", "deploy/gcp/README.txt", "deploy/azure/README.txt"):
        body = text(path)
        assert "first-admin-password.txt" in body, path
        assert "kubectl -n hawk logs" not in body and "logs -l" not in body, path


def test_connection_strings_are_never_on_a_command_line_and_the_database_is_verified() -> None:
    for path in ("deploy/helm/hawk-ai/README.txt", "deploy/aws/README.txt", "deploy/gcp/README.txt", "deploy/azure/README.txt"):
        body = text(path)
        assert "--from-literal" not in body, path
        assert "umask 077" in body and "mktemp -d" in body, path
    for path in ("deploy/helm/hawk-ai/README.txt", "deploy/aws/README.txt", "deploy/azure/README.txt"):
        assert "sslmode=verify-full" in text(path), path
    assert "sslmode=verify-ca" in text("deploy/gcp/README.txt")


# ---- Virtual machines (cloud-init, Azure, AWS, Google Cloud) ---------------------------------------------------------


def quadlet() -> str:
    data = yaml.safe_load(CLOUD_INIT.read_text(encoding="utf-8"))
    return next(f["content"] for f in data["write_files"] if f["path"].endswith(".container"))


def test_cloud_init_runs_the_appliance_hardened_and_holds_no_secret() -> None:
    content = CLOUD_INIT.read_text(encoding="utf-8")
    unit = quadlet()
    assert "DropCapability=ALL" in unit and "NoNewPrivileges=true" in unit and "ReadOnly=true" in unit
    assert set(re.findall(r"AddCapability=(.*)", unit)[0].split()) == {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}
    assert set(re.findall(r"@@[A-Z_]+@@", content)) == {"@@HAWK_HOST@@", "@@HAWK_IMAGE@@", "@@DATA_DEVICE@@", "@@PRIVATE_GATE@@"}
    assert not re.search(r"(?i)(password|token|secret)\s*[=:]\s*\S", content.split("# No password")[0].split("write_files")[-1])
    # A disk with a file system is never formatted.
    assert 'blkid "$dev" >/dev/null 2>&1 || mkfs.ext4' in content


def test_cloud_init_never_puts_the_data_on_the_system_disk_by_mistake() -> None:
    data = yaml.safe_load(CLOUD_INIT.read_text(encoding="utf-8"))
    files = {f["path"]: f["content"] for f in data["write_files"]}
    prepare = files["/usr/local/sbin/hawk-prepare-disk"]
    check = files["/usr/local/sbin/hawk-check-storage"]
    assert "exit 1" in prepare and "ERROR" in prepare  # a missing disk is an error, not a fallback
    assert '"none"' in prepare and "system-disk-ok" in prepare  # only on purpose
    assert "mountpoint -q /var/lib/containers" in check and "exit 1" in check
    assert "ExecStartPre=/usr/local/sbin/hawk-check-storage" in quadlet()


def test_the_private_gate_is_a_choice_every_template_fills_in_off_by_default() -> None:
    assert "Environment=HAWK_PRIVATE_GATE=@@PRIVATE_GATE@@" in quadlet()
    bicep = text("deploy/azure/vm.bicep")
    assert "param privateGate bool = false" in bicep and "'@@PRIVATE_GATE@@', privateGate ? 'on' : 'off'" in bicep
    for cloud in ("aws", "gcp"):
        main = text(f"deploy/{cloud}/appliance/main.tf")
        variables = text(f"deploy/{cloud}/appliance/variables.tf")
        assert '"@@PRIVATE_GATE@@", var.private_gate ? "on" : "off"' in main
        assert re.search(r'variable "private_gate" \{[^}]*type\s+= bool[^}]*default\s+= false', variables, re.DOTALL)
    assert "HAWK_PRIVATE_GATE: ${HAWK_PRIVATE_GATE:-off}" in text("deploy/compose.yaml")
    assert "- HAWK_PRIVATE_GATE" in text("deploy/appliance/compose.yaml")
    assert '"HAWK_PRIVATE_GATE"' in text("infra/appliance/rootfs/usr/local/bin/hawk-appliance")


def test_cloud_init_opens_web_ports_only_where_the_image_rejects_them_and_knows_oracle() -> None:
    data = yaml.safe_load(CLOUD_INIT.read_text(encoding="utf-8"))
    files = {f["path"]: f["content"] for f in data["write_files"]}
    script = files["/usr/local/sbin/hawk-open-web-ports"]
    # Left alone unless a reject rule is there (Oracle Cloud's Ubuntu); then 80 and 443 only, kept across restarts.
    # Per family: ip6tables rules only where ip6tables itself rejects. The rules are read into a variable (no pipe into
    # grep -q, which could kill the writer with SIGPIPE under pipefail).
    assert "for family in iptables ip6tables; do" in script and 'rejects "$family" || continue' in script
    assert "| grep" not in script and "pipefail" not in script
    assert set(re.findall(r"for port in ([0-9 ]+);", script)[0].split()) == {"80", "443"}
    assert "netfilter-persistent save" in script
    assert "/usr/local/sbin/hawk-open-web-ports" in [c[0] if isinstance(c, list) else c for c in data["runcmd"]]
    assert "iptables-persistent" not in data.get("packages", [])  # it would remove ufw elsewhere
    assert "/dev/oracleoci/oraclevdb" in CLOUD_INIT.read_text(encoding="utf-8")
    assert "Oracle" in text("deploy/INSTALL-OPTIONS.txt")


def test_azure_vm_has_no_password_no_ssh_from_the_internet_and_trusted_launch() -> None:
    bicep = text("deploy/azure/vm.bicep")
    assert "disablePasswordAuthentication: true" in bicep
    assert "destinationPortRange: '22'" not in bicep
    assert {m for m in re.findall(r"destinationPortRange: '(\d+)'", bicep)} == {"443", "80"}
    assert "securityType: 'TrustedLaunch'" in bicep and "secureBootEnabled: true" in bicep
    assert "deleteOption: 'Detach'" in bicep  # the data disk outlives the VM
    assert "/dev/disk/azure/data/by-lun/0" in bicep  # the disk by its LUN, never /dev/sdc
    assert "az vm run-command invoke" in bicep and "az vm run-command invoke" in text("deploy/azure/README.txt")
    assert "hostChecked" in bicep  # hawkHost validated before it reaches cloud-init


def test_azure_aks_keeps_data_private_and_tls_only() -> None:
    bicep = text("deploy/azure/aks.bicep")
    assert bicep.count("publicNetworkAccess: 'Disabled'") == 2  # PostgreSQL and Redis
    assert "enableNonSslPort: false" in bicep and "minimumTlsVersion: '1.2'" in bicep
    assert "disableLocalAccounts: true" in bicep and "enableAzureRBAC: true" in bicep
    assert "networkPolicy: 'cilium'" in bicep
    assert "enablePurgeProtection: true" in bicep
    assert re.search(r"@secure\(\)\s*@minLength\(32\)\s*param postgresAdminPassword string\n", bicep)
    assert "output" not in "\n".join(line for line in bicep.splitlines() if "Password" in line or "listKeys" in line)
    # No node identity may read the Key Vault (any pod can get a node's token); a workload identity federated to the
    # release's service account does.
    assert "csiKvReader" not in bicep and "azureKeyvaultSecretsProvider" not in bicep.split("resource workload")[1]
    assert "federatedIdentityCredentials" in bicep and "system:serviceaccount:${kubernetesNamespace}:${kubernetesServiceAccount}" in bicep
    assert "output workloadIdentityClientId" in bicep
    # The Key Vault: a private endpoint, deny by default, public access only for the listed addresses.
    assert "privatelink.vaultcore.azure.net" in bicep and "defaultAction: 'Deny'" in bicep
    assert "publicNetworkAccess: empty(keyVaultAllowedIpRanges) ? 'Disabled' : 'Enabled'" in bicep
    # The API server is never open to every address.
    assert re.search(r"@minLength\(1\)\s*param apiServerAuthorizedIpRanges array\n", bicep)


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
    # Internet access from the first boot, before the Elastic IP is attached; through NAT without a public address.
    assert has(appliance, "associate_public_ip_address", "var.public_ip")
    assert 'resource "aws_nat_gateway" "hawk"' in appliance
    assert has(appliance, "route_table_id", "var.public_ip ? aws_route_table.public.id : aws_route_table.private[0].id")


def test_gcp_ssh_through_iap_only_and_private_data() -> None:
    appliance = text("deploy/gcp/appliance/main.tf")
    gke = text("deploy/gcp/gke/main.tf")
    assert has(appliance, "source_ranges", '["35.235.240.0/20"]') and has(appliance, "ports", '["22"]')
    assert has(appliance, "ports", '["443", "80"]')
    assert has(appliance, "enable_secure_boot", "true") and has(appliance, "enable-oslogin", '"TRUE"')
    assert has(gke, "ipv4_enabled", "false") and has(gke, "ssl_mode", '"ENCRYPTED_ONLY"')
    assert has(gke, "transit_encryption_mode", '"SERVER_AUTHENTICATION"') and has(gke, "auth_enabled", "true")
    assert has(gke, "enable_private_nodes", "true")
    assert 'resource "google_compute_router_nat" "hawk"' in appliance and has(appliance, "count", "var.public_ip ? 0 : 1")


def test_terraform_refuses_a_host_that_is_not_a_dns_name() -> None:
    for path in ("deploy/aws/appliance/variables.tf", "deploy/gcp/appliance/variables.tf"):
        tf = text(path)
        block = tf[tf.index('variable "hawk_host"'):]
        block = block[: block.index("\n}\n")]
        assert "validation" in block and "can(regex(" in block, path
        pattern = re.search(r'regex\("(.*)", var\.hawk_host\)', block).group(1).replace("\\\\", "\\")
        assert re.fullmatch(pattern, "hawk.example.com") and not re.fullmatch(pattern, "Hawk.example.com")
        assert not re.fullmatch(pattern, "hawk.example.com\nruncmd: x") and not re.fullmatch(pattern, "hawk")


def test_the_workflow_installs_its_python_tools_by_hash() -> None:
    workflow = text(".github/workflows/deploy-options.yml")
    assert "--require-hashes" in workflow and "infra/ci/deploy-options.requirements.txt" in workflow
    assert "pip install --quiet pyyaml" not in workflow
    requirements = text("infra/ci/deploy-options.requirements.txt")
    for name in ("pyyaml", "pytest", "pluggy", "iniconfig", "packaging", "pygments"):
        assert re.search(rf"(?m)^{name}==\S+ \\\n\s+--hash=sha256:[0-9a-f]{{64}}", requirements), name
    assert "caddy validate" in workflow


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
        unit = quadlet().replace("@@HAWK_IMAGE@@", "ghcr.io/cxsmtp/hk-appliance:0.0.0").replace("@@HAWK_HOST@@", "hawk.example.com").replace("@@PRIVATE_GATE@@", "off")
        (out / "hawk-ai.container").write_text(unit, encoding="utf-8")
    else:
        raise SystemExit(__doc__)


def test_the_port_script_opens_80_and_443_only_in_the_families_that_reject(tmp_path) -> None:
    """Run with stand-in iptables / ip6tables: IPv4 rejects (as on Oracle Cloud's Ubuntu), IPv6 does not."""

    data = yaml.safe_load(CLOUD_INIT.read_text(encoding="utf-8"))
    script = tmp_path / "hawk-open-web-ports"
    script.write_text({f["path"]: f["content"] for f in data["write_files"]}["/usr/local/sbin/hawk-open-web-ports"])
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    fakes = {
        "iptables": 'case "$1" in -S) printf -- "-P INPUT ACCEPT\\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\\n";; -C) exit 1;; esac',
        "ip6tables": 'case "$1" in -S) printf -- "-P INPUT ACCEPT\\n";; -C) exit 1;; esac',
        "netfilter-persistent": "true",
    }
    for name, body in fakes.items():
        path = bin_dir / name
        path.write_text(f'#!/bin/bash\necho "{name} $*" >> "$LOG"\n{body}\n')
        path.chmod(0o755)
    result = subprocess.run(["bash", str(script)], env={"PATH": f"{bin_dir}:/usr/bin:/bin", "LOG": str(log)}, capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    calls = log.read_text().splitlines()
    inserted = [c for c in calls if " -I INPUT 1 " in c]
    assert inserted == [
        "iptables -I INPUT 1 -p tcp -m state --state NEW --dport 80 -j ACCEPT",
        "iptables -I INPUT 1 -p tcp -m state --state NEW --dport 443 -j ACCEPT",
    ]
    assert "netfilter-persistent save" in calls
    # Nothing rejects: nothing is touched, nothing saved.
    (bin_dir / "iptables").write_text('#!/bin/bash\necho "iptables $*" >> "$LOG"\ncase "$1" in -S) echo "-P INPUT ACCEPT";; esac\n')
    log.write_text("")
    subprocess.run(["bash", str(script)], env={"PATH": f"{bin_dir}:/usr/bin:/bin", "LOG": str(log)}, check=True, timeout=30)
    assert [c for c in log.read_text().splitlines() if "-S" not in c] == []
