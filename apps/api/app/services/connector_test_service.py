"""Test connection (Integrations → the connector → Test connection; POST /monitoring/connectors/{id}/test).

Each step is said in plain words: whether Hawk AI may contact the address, whether the sign-in worked, and one small
read per kind of data, naming the permission to grant when the provider answers 403. Nothing is stored.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from app.db.models.monitoring import Connector
from app.services.connector_secret_service import decrypt_connector_secrets
from app.services.integration_connector_service import (
    PROVIDERS,
    _authenticate_http,
    _fetch_records,
    _resolve_endpoint,
    _sailpoint_signal_mappings,
    explain_connector_error,
    run_provider_pull,
    validate_monitoring_connector_destination,
)


def _small(endpoint: str) -> str:
    endpoint = re.sub(r"(\$top=)\d+", r"\g<1>1", endpoint)
    return re.sub(r"(?<![a-z_])(limit=|maxResults=|count=|pageSize=)\d+", r"\g<1>1", endpoint)


def _result(steps: list[dict[str, Any]]) -> dict[str, Any]:
    ok = bool(steps) and all(step["ok"] for step in steps)
    failed = [step for step in steps if not step["ok"]]
    if ok:
        message = "Connection works: signed in and every read answered."
    elif failed and failed[0]["step"] in {"Address", "Sign-in", "Configuration"}:
        message = failed[0]["message"]
    else:
        message = "Signed in, but some reads failed: " + " ".join(step["message"] for step in failed)
    return {"ok": ok, "message": message, "steps": steps}


def _test_checkmarx(connector_config: dict[str, Any], secrets: dict[str, Any]) -> dict[str, Any]:
    import httpx

    from app.services.checkmarx_one_service import create_client_from_connector_config, explain_checkmarx_http_error, resolve_checkmarx_endpoints

    provider = PROVIDERS["checkmarx"]
    steps: list[dict[str, Any]] = []
    try:
        policy = validate_monitoring_connector_destination(provider_key="checkmarx", connector_config=connector_config)
        endpoints = resolve_checkmarx_endpoints(connector_config, secrets)
        client = create_client_from_connector_config(connector_config, secrets, destination_policy=policy)
    except Exception as exc:  # noqa: BLE001
        steps.append({"step": "Configuration", "ok": False, "message": explain_connector_error(provider, exc)})
        return _result(steps)
    steps.append(
        {
            "step": "Address",
            "ok": True,
            "message": f"Checkmarx One at {endpoints['api_url']} (sign-in at {endpoints['iam_url']}, tenant {endpoints['tenant_name']}).",
        }
    )
    try:
        client.authenticate()
        steps.append({"step": "Sign-in", "ok": True, "message": "Signed in to Checkmarx One."})
    except Exception as exc:  # noqa: BLE001
        steps.append({"step": "Sign-in", "ok": False, "message": explain_connector_error(provider, exc)})
        return _result(steps)
    scan_id = ""
    for label, path, params, key in (
        ("Projects", "/api/projects", {"limit": 1, "offset": 0}, "projects"),
        ("Scans", "/api/scans", {"limit": 1, "offset": 0, "statuses": "Completed,Partial", "sort": "-created_at"}, "scans"),
    ):
        try:
            payload = client._get(path, params=params)  # noqa: SLF001
            rows = payload.get(key) or []
            total = payload.get("filteredTotalCount", payload.get("totalCount", len(rows)))
            steps.append({"step": label, "ok": True, "message": f"Read {label.lower()}: {total} available."})
            if key == "scans" and rows:
                scan_id = str(rows[0].get("id") or "")
        except httpx.HTTPStatusError as exc:
            steps.append({"step": label, "ok": False, "message": str(explain_checkmarx_http_error(exc, what=f"the {label.lower()} ({path})", api_url=client.api_url))})
        except Exception as exc:  # noqa: BLE001
            steps.append({"step": label, "ok": False, "message": explain_connector_error(provider, exc)})
    if scan_id:
        try:
            payload = client._get("/api/results", params={"scan-id": scan_id, "limit": 1, "offset": 0})  # noqa: SLF001
            steps.append({"step": "Results", "ok": True, "message": f"Read the latest scan's results: {payload.get('totalCount', 0)} findings."})
        except httpx.HTTPStatusError as exc:
            steps.append({"step": "Results", "ok": False, "message": str(explain_checkmarx_http_error(exc, what="the results (/api/results)", api_url=client.api_url))})
        except Exception as exc:  # noqa: BLE001
            steps.append({"step": "Results", "ok": False, "message": explain_connector_error(provider, exc)})
    return _result(steps)


def check_connector_connection(connector: Connector) -> dict[str, Any]:
    provider_key = connector.provider_key or connector.connector_type
    provider = PROVIDERS.get(provider_key)
    if provider is None:
        return _result([{"step": "Configuration", "ok": False, "message": f"Hawk AI has no connector for '{provider_key}'."}])
    if not provider.supports_live_pull:
        return _result([{"step": "Configuration", "ok": False, "message": provider.stub_reason or f"{provider.display_name} has no live pull."}])
    connector_config = dict(connector.config or {})
    steps: list[dict[str, Any]] = []
    try:
        policy = validate_monitoring_connector_destination(provider_key=provider_key, connector_config=connector_config)
    except Exception as exc:  # noqa: BLE001 - checked before the secrets are decrypted, as the pull does
        return _result([{"step": "Address", "ok": False, "message": explain_connector_error(provider, exc)}])
    try:
        secrets = decrypt_connector_secrets(connector.encrypted_secrets)
    except ValueError:
        return _result([{"step": "Configuration", "ok": False, "message": "The saved credentials cannot be read on this server: enter them again."}])
    if provider.key == "checkmarx":
        return _test_checkmarx(connector_config, secrets)
    if provider.auth_mode == "aws_sdk":
        pulled = run_provider_pull(provider_key=provider_key, connector_config=connector_config, secrets=secrets)
        ok = pulled.status in {"success", "partial"}
        return _result([{"step": "Sign-in and reads", "ok": ok, "message": pulled.error or "Signed in to AWS and read CloudTrail, IAM and S3."}])
    try:
        base_url, headers, auth_error = _authenticate_http(provider, connector_config, secrets, destination_policy=policy)
    except Exception as exc:  # noqa: BLE001
        return _result([{"step": "Sign-in", "ok": False, "message": explain_connector_error(provider, exc)}])
    if auth_error:
        return _result([{"step": "Sign-in", "ok": False, "message": auth_error}])
    steps.append({"step": "Sign-in", "ok": True, "message": f"Signed in to {provider.display_name}."})
    mappings = _sailpoint_signal_mappings(connector_config, secrets) if provider.key == "sailpoint" else provider.signal_mappings
    seen: set[str] = set()
    for mapping in mappings:
        endpoint = _small(_resolve_endpoint(mapping.endpoint, {**connector_config, **secrets}))
        if endpoint in seen:
            continue
        seen.add(endpoint)
        label = endpoint.split("?")[0]
        try:
            _fetch_records(provider, replace(mapping, max_records=1), url=f"{base_url}{endpoint}", headers=headers, destination_policy=policy)
            steps.append({"step": label, "ok": True, "message": f"Read {label}."})
        except Exception as exc:  # noqa: BLE001
            steps.append({"step": label, "ok": False, "message": explain_connector_error(provider, exc, what=label, permission=mapping.permission)})
    return _result(steps)
