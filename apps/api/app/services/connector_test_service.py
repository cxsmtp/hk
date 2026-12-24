"""Test connection (Integrations → the connector → Test connection; POST /monitoring/connectors/{id}/test).

Each step is said in plain words: whether Hawk AI may contact the address, whether the sign-in worked, and one small
read per kind of data, naming the permission to grant when the provider answers 403. Nothing is stored.
"""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.models.monitoring import Connector
from app.services.connector_secret_service import decrypt_connector_secrets
from app.services.integration_connector_service import (
    PROVIDERS,
    _authenticate_http,
    _fetch_records,
    _endpoint_urls,
    _resolve_endpoint,
    _connector_verify,
    _mapping_fields,
    _monitoring_destination_source,
    _query_read,
    _sailpoint_signal_mappings,
    ReadWindow,
    config_on,
    connector_http_session,
    query_read_label,
    read_context,
    small_page_endpoint,
    explain_connector_error,
    run_provider_pull,
    validate_monitoring_connector_destination,
)


def _small(endpoint: str) -> str:
    return small_page_endpoint(endpoint)


def _result(steps: list[dict[str, Any]]) -> dict[str, Any]:
    ok = bool(steps) and all(step["ok"] for step in steps)
    failed = [step for step in steps if not step["ok"]]
    skipped = [step for step in steps if step.get("skipped")]
    if ok and skipped:
        message = "Connection works: signed in and every read answered; " + " ".join(step["message"] for step in skipped)
    elif ok:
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
        from app.services.integration_connector_service import aws_test_steps

        # One small read each (a page of one, the pull's own parameters), never the whole pull.
        with connector_http_session(policy, source=_monitoring_destination_source(provider.key)):
            return _result(aws_test_steps(secrets, connector_config, destination_policy=policy))
    try:
        verify = _connector_verify(provider, connector_config)
    except ValueError as exc:
        return _result([{"step": "Configuration", "ok": False, "message": str(exc)}])
    with connector_http_session(policy, source=_monitoring_destination_source(provider.key), verify=verify):
        return _test_http(provider, connector_config, secrets, policy=policy)


def _test_http(provider: Any, connector_config: dict[str, Any], secrets: dict[str, Any], *, policy: Any) -> dict[str, Any]:
    """Sign in, then each read once with the pull's own parameters (only the page size is one)."""

    steps: list[dict[str, Any]] = []
    try:
        base_url, headers, auth_error = _authenticate_http(provider, connector_config, secrets, destination_policy=policy)
    except Exception as exc:  # noqa: BLE001
        return _result([{"step": "Sign-in", "ok": False, "message": explain_connector_error(provider, exc)}])
    if auth_error:
        return _result([{"step": "Sign-in", "ok": False, "message": auth_error}])
    steps.append({"step": "Sign-in", "ok": True, "message": f"Signed in to {provider.display_name}."})
    mappings = _sailpoint_signal_mappings(connector_config, secrets) if provider.key == "sailpoint" else provider.signal_mappings
    context = read_context(connector_config, secrets)
    seen: set[str] = set()
    parents: dict[str, list[dict[str, Any]] | None] = {}
    for mapping in mappings:
        if mapping.source:
            continue
        if mapping.endpoint == "custom:purview_audit":
            label = "Purview audit"
            if label in seen:
                continue  # one check for every Purview read: they all list the same audit log queries
            seen.add(label)
            try:
                _fetch_records(provider, replace(mapping, endpoint="", max_records=1), url=f"{base_url}/security/auditLog/queries", headers=headers, destination_policy=policy)
                steps.append({"step": label, "ok": True, "message": "Listed audit log queries (audit records arrive one pull after they are asked for)."})
            except Exception as exc:  # noqa: BLE001
                steps.append({"step": label, "ok": False, "message": explain_connector_error(provider, exc, what=label, permission=mapping.permission)})
            continue
        query_read = _query_read(mapping)
        if mapping.needs_config and not config_on(connector_config, mapping.needs_config):
            label = query_read_label(mapping) if query_read else _resolve_endpoint(mapping.endpoint, context).split("?")[0].split("/{{")[0]
            why = mapping.needs or f"the connector has no {mapping.needs_config.replace('_', ' ')}"
            steps.append({"step": label, "ok": True, "skipped": True, "message": f"Skipped {label}: {why}."})
            continue
        if query_read is not None:
            label = query_read_label(mapping)
            if mapping.endpoint == "custom:chatgpt_dlp":
                steps.append({"step": label, "ok": True, "message": "Message text is checked with the conversations at each pull; the text is not kept."})
                continue
            now = datetime.now(timezone.utc)
            try:
                # The pull's own query over the last day, one row: the query's syntax and the permission are checked.
                records, _ = query_read(provider=provider, mapping=mapping, base_url=base_url, headers=headers, connector_config=connector_config, window=ReadWindow(since=now - timedelta(days=1), until=now), policy=policy, parents=parents, probe=True)
                steps.append({"step": label, "ok": True, "message": f"Ran {label}: {'it answered rows' if records else 'it ran and answered no rows for the last day'}."})
            except Exception as exc:  # noqa: BLE001
                steps.append({"step": label, "ok": False, "message": explain_connector_error(provider, exc, what=label, permission=mapping.permission, not_found=mapping.not_found)})
            continue
        small = replace(mapping, max_records=1, match_any=(), detail_max=1)
        urls = [_small(url) for url in _endpoint_urls(mapping, base_url=base_url, context_fields=_mapping_fields(mapping, context), parents=parents)]
        label = _resolve_endpoint(mapping.endpoint, context).split("?")[0].replace("{{parent_id}}", "(each account)")
        if mapping.per_parent and not urls:
            parents[mapping.signal_key] = []
            if parents.get(mapping.per_parent) is not None:
                steps.append({"step": label, "ok": True, "message": f"Nothing to read under {mapping.per_parent.replace('_', ' ')}: none found."})
            continue
        if urls and urls[0] in seen:
            continue
        seen.update(urls)
        try:
            records: list[dict[str, Any]] = []
            for url in urls[:1]:
                records.extend(_fetch_records(provider, small, url=url, headers=headers, destination_policy=policy, base_url=base_url, max_pages=1))
            parents[mapping.signal_key] = records
            steps.append({"step": label, "ok": True, "message": f"Read {label}."})
        except Exception as exc:  # noqa: BLE001
            parents[mapping.signal_key] = None
            steps.append({"step": label, "ok": False, "message": explain_connector_error(provider, exc, what=label, permission=mapping.permission, not_found=mapping.not_found)})
    if provider.key == "microsoft_defender":
        steps.extend(_defender_endpoint_steps(connector_config, secrets, policy=policy, graph_headers=headers))
    return _result(steps)


def _defender_endpoint_steps(connector_config: dict[str, Any], secrets: dict[str, Any], *, policy: Any, graph_headers: dict[str, str]) -> list[dict[str, Any]]:
    """Microsoft Defender for Endpoint: a step per permission (token, devices, software, vulnerabilities, alerts,
    advanced hunting), each passed, failed or skipped with the reason."""

    from app.services.defender_endpoint_service import (
        DefenderEndpointError,
        client_from_connector,
        endpoint_api_enabled,
        test_steps,
    )

    if not endpoint_api_enabled(connector_config):
        return [{"step": "Defender for Endpoint", "ok": True, "skipped": True, "message": "Skipped: the Defender for Endpoint API region is Off, so only Microsoft Graph alerts and incidents are read."}]
    try:
        client = client_from_connector(connector_config, secrets, destination_policy=policy)
    except DefenderEndpointError as exc:
        return [{"step": "Defender for Endpoint sign-in", "ok": False, "message": exc.message}]
    except Exception as exc:  # noqa: BLE001
        return [{"step": "Defender for Endpoint sign-in", "ok": False, "message": explain_connector_error(PROVIDERS["microsoft_defender"], exc)}]
    return test_steps(client, graph_headers=graph_headers)
