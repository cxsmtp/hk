"""Connector reads that are a query, not a GET of a list (HK-00.03.44).

The engine (app/services/integration_connector_service.py) reads most vendors with a GET per page. These answer a
POSTed query instead, so each has its own function here, called for a SignalMapping whose endpoint is
``custom:<name>``; everything else stays the engine's: the sign-in, the destination policy and the pull's HTTP client
(retries, Retry-After), the time-window cursor in pull_state["reads"], the items (upserted by the vendor's id or the
record's hash) and the plain-words errors.

- ``sentinel_query``: Microsoft Sentinel's Log Analytics workspace, one KQL query over the cursor's window
  (POST https://api.loganalytics.io/v1/workspaces/{id}/query, {"query", "timespan": "since/until"}).
- ``splunk_search``: Splunk's REST export (POST /services/search/jobs/export, output_mode=json, earliest_time and
  latest_time as the cursor's window), one JSON result per line.
- ``gcp_audit_logs``: Cloud Audit Logs of Vertex AI (POST https://logging.googleapis.com/v2/entries:list with a filter on
  protoPayload.serviceName and the window, pageToken in the body).
- ``chatgpt_dlp``: the ChatGPT Enterprise conversations already read this pull, their message text checked by the DLP
  pipeline (app/services/sensitive_data_detection_service.py). Only what was found is kept (entity types, categories,
  scores), never the text, and only when the connector turns message scanning on.

Each function answers (records, outcome) where outcome is what advance_window needs: complete, newest, oldest.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Callable

#: The most rows one query read keeps per pull; a capped read carries on from its cursor at the next pull.
QUERY_MAX_ROWS = 5000
#: The most Cloud Logging entries per pull (entries:list allows 60 requests a minute per project).
GCP_LOG_MAX_ENTRIES = 5000
GCP_LOG_PAGE = 1000
#: ChatGPT conversations whose text is checked per pull (each is a DLP scan).
CHATGPT_DLP_MAX_CONVERSATIONS = 500

#: Words naming AI applications and services, for the default Sentinel and Splunk queries.
AI_APP_NAMES = ("ChatGPT", "OpenAI", "Copilot", "Claude", "Anthropic", "Gemini", "Perplexity", "Mistral", "Midjourney", "DeepSeek", "Grok", "Hugging Face", "Cohere", "Cursor", "Otter.ai", "Jasper", "Poe")
AI_DOMAINS = ("chatgpt.com", "openai.com", "claude.ai", "anthropic.com", "gemini.google.com", "copilot.microsoft.com", "perplexity.ai", "mistral.ai", "deepseek.com", "grok.com", "huggingface.co", "cohere.com", "poe.com", "midjourney.com", "character.ai")


def _kql_list(values: tuple[str, ...]) -> str:
    return ", ".join(json.dumps(value) for value in values)


#: What the Sentinel connector runs when no query is saved: AI sign-ins (SigninLogs), Copilot and AI app interactions
#: (OfficeActivity) and proxy or firewall traffic to AI services (CommonSecurityLog). isfuzzy=true: a workspace without
#: one of these tables answers the others. Not checked against a live workspace (HK-00.03.44): column names are those
#: of the documented schemas.
DEFAULT_KQL = (
    "union isfuzzy=true "
    f"(SigninLogs | where AppDisplayName has_any ({_kql_list(AI_APP_NAMES)}) or ResourceDisplayName has_any ({_kql_list(AI_APP_NAMES)}) "
    "| project TimeGenerated, Table=\"SigninLogs\", User=UserPrincipalName, App=AppDisplayName, IPAddress, Result=tostring(ResultType)), "
    "(OfficeActivity | where Operation in (\"CopilotInteraction\", \"AIAppInteraction\", \"ConnectedAIAppInteraction\") "
    "| project TimeGenerated, Table=\"OfficeActivity\", User=UserId, App=Operation, IPAddress=ClientIP, Result=ResultStatus), "
    f"(CommonSecurityLog | where DestinationHostName has_any ({_kql_list(AI_DOMAINS)}) or RequestURL has_any ({_kql_list(AI_DOMAINS)}) "
    "| project TimeGenerated, Table=\"CommonSecurityLog\", User=SourceUserName, App=DestinationHostName, IPAddress=SourceIP, Result=DeviceAction)"
)

#: What the Splunk connector runs when no search is saved: any event naming an AI service's domain.
DEFAULT_SPL = "search index=* (" + " OR ".join(f'"{domain}"' for domain in AI_DOMAINS) + ")"

#: SPL commands that write, send or run something: a connector only reads, so a search naming one is refused.
SPL_FORBIDDEN_COMMANDS = (
    "delete", "collect", "mcollect", "meventcollect", "tscollect", "outputlookup", "outputcsv", "outputtext",
    "sendemail", "sendalert", "script", "run", "runshellscript", "dump", "sendresults", "map", "rest",
)


class QueryRefusedError(ValueError):
    """The vendor refused the query itself (syntax, a missing table or column); the message says why in plain words."""


def _parse_time(value: Any) -> datetime | None:
    from app.services.integration_connector_service import _parse_time as parse

    return parse(value)


def _iso(moment: datetime) -> str:
    from app.services.integration_connector_service import _iso as iso

    return iso(moment)


def _outcome(records: list[dict[str, Any]], *, field: str, complete: bool) -> dict[str, Any]:
    times = [t for t in (_parse_time(row.get(field)) for row in records) if t is not None]
    return {"complete": complete, "newest": max(times) if times else None, "oldest": min(times) if times else None}


def _send(method: str, url: str, *, provider: Any, policy: Any, **kwargs: Any) -> Any:
    from app.services.integration_connector_service import _monitoring_destination_source, _send as send

    return send(method, url, source=_monitoring_destination_source(provider.key), policy=policy, **kwargs)


def _json(response: Any) -> Any:
    from app.services.integration_connector_service import VendorMalformedError

    try:
        return response.json()
    except ValueError as exc:
        raise VendorMalformedError("not JSON") from exc


def _title(record: dict[str, Any], keys: tuple[str, ...], fallback: str) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value)
    return fallback


# ── Microsoft Sentinel (Log Analytics query API) ─────────────────────────────────────────────────────────────────


def saved_kql(connector_config: dict[str, Any]) -> str:
    return str(connector_config.get("kql_query") or "").strip() or DEFAULT_KQL


def _sentinel_error(response: Any) -> str:
    """The innermost message of a Log Analytics error (BadArgumentError → SyntaxError → "… line 1, position 4")."""

    try:
        error = response.json().get("error")
    except Exception:  # noqa: BLE001
        return ""
    messages: list[str] = []
    while isinstance(error, dict):
        if error.get("message"):
            messages.append(str(error["message"]))
        error = error.get("innererror")
    return messages[-1] if messages else ""


def sentinel_query(*, provider: Any, base_url: str, headers: dict[str, str], connector_config: dict[str, Any], window: Any, policy: Any, probe: bool = False, **_: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The saved KQL over the cursor's window (the timespan), oldest first, at most QUERY_MAX_ROWS rows."""

    workspace = str(connector_config.get("workspace_id") or "").strip()
    cap = 1 if probe else QUERY_MAX_ROWS
    query = f"{saved_kql(connector_config)}\n| sort by TimeGenerated asc\n| take {cap}"
    response = _send(
        "POST",
        f"{base_url}/workspaces/{workspace}/query",
        provider=provider,
        policy=policy,
        headers={**headers, "Content-Type": "application/json"},
        json={"query": query, "timespan": f"{_iso(window.since)}/{_iso(window.until)}"},
    )
    if response.status_code == 400:
        reason = _sentinel_error(response) or "the query was not accepted"
        raise QueryRefusedError(
            f"Microsoft Sentinel refused the KQL query: {reason}. Check it in the workspace's Logs blade; it must keep the "
            "TimeGenerated column (Hawk AI sorts by it and reads only rows newer than its cursor)."
        )
    response.raise_for_status()
    payload = _json(response)
    tables = payload.get("tables") if isinstance(payload, dict) else None
    if not isinstance(tables, list):
        from app.services.integration_connector_service import VendorMalformedError

        raise VendorMalformedError("no result tables")
    records: list[dict[str, Any]] = []
    for table in tables[:1]:
        if not isinstance(table, dict):
            continue
        columns = [str(col.get("name") or f"column{i}") for i, col in enumerate(table.get("columns") or []) if isinstance(col, dict)]
        for row in table.get("rows") or []:
            if isinstance(row, list):
                record = dict(zip(columns, row))
                record["title"] = _title(record, ("Title", "App", "AppDisplayName", "Activity", "OperationName", "Operation"), "Sentinel row")
                if record.get("TimeGenerated"):
                    record["observed_time"] = record["TimeGenerated"]
                records.append(record)
    return records, _outcome(records, field="TimeGenerated", complete=len(records) < cap)


# ── Splunk (REST search export) ──────────────────────────────────────────────────────────────────────────────────


def saved_spl(connector_config: dict[str, Any]) -> str:
    """The saved search as Splunk takes it: one starting with neither "search" nor "|" gets "search " in front.
    Raises QueryRefusedError for a search that would write or send something."""

    text = str(connector_config.get("spl_query") or "").strip() or DEFAULT_SPL
    if not (text.lower().startswith("search ") or text.startswith("|")):
        text = f"search {text}"
    for command in re.findall(r"\|\s*([A-Za-z_]+)", text):
        if command.lower() in SPL_FORBIDDEN_COMMANDS:
            raise QueryRefusedError(f"Splunk: the search uses | {command.lower()}, which writes or sends data. A connector only reads: remove it.")
    return text


def _splunk_record(result: dict[str, Any]) -> dict[str, Any]:
    record = {str(k): v for k, v in result.items() if k != "_raw"}
    if result.get("_cd") and result.get("_bkt"):
        record["id"] = f"{result['_bkt']}:{result['_cd']}"
    where = _title(result, ("app", "dest", "url", "dest_host", "host"), "")
    record["title"] = f"{result.get('sourcetype') or 'event'}: {where}" if where else str(result.get("sourcetype") or "Splunk event")
    if result.get("_time"):
        record["observed_time"] = result["_time"]
    return record


def splunk_search(*, provider: Any, base_url: str, headers: dict[str, str], connector_config: dict[str, Any], window: Any, policy: Any, probe: bool = False, **_: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The saved search over the cursor's window, newest first (Splunk's order), at most QUERY_MAX_ROWS results."""

    cap = 1 if probe else QUERY_MAX_ROWS
    search = f"{saved_spl(connector_config)} | head {cap}"
    response = _send(
        "POST",
        f"{base_url}/services/search/jobs/export",
        provider=provider,
        policy=policy,
        headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
        data={
            "search": search,
            "output_mode": "json",
            "earliest_time": str(int(window.since.timestamp())),
            "latest_time": str(int(window.until.timestamp())),
        },
        timeout=120.0,
    )
    response.raise_for_status()
    records: list[dict[str, Any]] = []
    problems: list[str] = []
    for line in str(response.text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        for message in row.get("messages") or []:
            if isinstance(message, dict) and str(message.get("type") or "").upper() in {"ERROR", "FATAL"}:
                problems.append(str(message.get("text") or "")[:300])
        if row.get("preview") is True:
            continue
        result = row.get("result")
        if isinstance(result, dict):
            records.append(_splunk_record(result))
    if problems and not records:
        raise QueryRefusedError(f"Splunk refused the search: {problems[0]}")
    return records, _outcome(records, field="_time", complete=len(records) < cap)


# ── Google Cloud Audit Logs (Vertex AI) ──────────────────────────────────────────────────────────────────────────

LOGGING_URL = "https://logging.googleapis.com/v2/entries:list"


def _audit_entry(entry: dict[str, Any]) -> dict[str, Any]:
    proto = entry.get("protoPayload") if isinstance(entry.get("protoPayload"), dict) else {}
    auth = proto.get("authenticationInfo") if isinstance(proto.get("authenticationInfo"), dict) else {}
    status = proto.get("status") if isinstance(proto.get("status"), dict) else {}
    request_meta = proto.get("requestMetadata") if isinstance(proto.get("requestMetadata"), dict) else {}
    record: dict[str, Any] = {
        "id": entry.get("insertId"),
        "title": proto.get("methodName") or entry.get("logName") or "Vertex AI audit entry",
        "timestamp": entry.get("timestamp"),
        "observed_time": entry.get("timestamp"),
        "severity": str(entry.get("severity") or "").lower(),
        "method": proto.get("methodName"),
        "resource_name": proto.get("resourceName"),
        "actor_email": auth.get("principalEmail"),
        "caller_ip": request_meta.get("callerIp"),
        "status_code": status.get("code", 0),
        "status_message": str(status.get("message") or "")[:300],
        "log_name": entry.get("logName"),
        "category": "Data Access" if "data_access" in str(entry.get("logName") or "") else "Admin Activity",
    }
    return {k: v for k, v in record.items() if v not in (None, "")}


def gcp_audit_logs(*, provider: Any, headers: dict[str, str], connector_config: dict[str, Any], window: Any, policy: Any, probe: bool = False, **_: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Vertex AI's audit entries (Admin Activity, and Data Access where the project turned them on) of the window,
    oldest first, every page (pageToken in the body) up to GCP_LOG_MAX_ENTRIES."""

    project = str(connector_config.get("project_id") or "").strip()
    cap = 1 if probe else GCP_LOG_MAX_ENTRIES
    body: dict[str, Any] = {
        "resourceNames": [f"projects/{project}"],
        "filter": (
            'protoPayload.serviceName="aiplatform.googleapis.com" '
            f'AND timestamp>="{_iso(window.since)}" AND timestamp<"{_iso(window.until)}"'
        ),
        "orderBy": "timestamp asc",
        "pageSize": min(cap, GCP_LOG_PAGE),
    }
    records: list[dict[str, Any]] = []
    complete = True
    pages = 0
    while True:
        pages += 1
        response = _send("POST", LOGGING_URL, provider=provider, policy=policy, headers={**headers, "Content-Type": "application/json"}, json=body)
        response.raise_for_status()
        payload = _json(response)
        entries = payload.get("entries") if isinstance(payload, dict) else None
        if not isinstance(payload, dict) or not isinstance(entries if entries is not None else [], list):
            from app.services.integration_connector_service import VendorMalformedError

            raise VendorMalformedError("no list of log entries")
        entries = entries or []
        records.extend(_audit_entry(e) for e in entries if isinstance(e, dict))
        token = payload.get("nextPageToken")
        if not token:
            break
        if len(records) >= cap or pages >= 50:
            complete = False
            break
        body["pageToken"] = str(token)
    records = records[:cap] if probe else records
    return records, _outcome(records, field="timestamp", complete=complete)


# ── ChatGPT Enterprise message text → DLP ───────────────────────────────────────────────────────────────────────


def _message_texts(conversation: dict[str, Any]) -> tuple[list[str], bool]:
    """The text parts of a conversation's messages, and whether the Compliance API said there are more than it sent.
    Shape as documented for the Compliance API's conversations (messages: {data: [{author, content: {parts}}], has_more});
    not checked against a live workspace (HK-00.03.44)."""

    messages = conversation.get("messages")
    rows = messages.get("data") if isinstance(messages, dict) else messages
    more = bool(messages.get("has_more")) if isinstance(messages, dict) else False
    texts: list[str] = []
    for message in rows if isinstance(rows, list) else []:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if isinstance(content, dict) and isinstance(content.get("text"), str):
            parts = [content["text"]]
        for part in parts if isinstance(parts, list) else []:
            if isinstance(part, str) and part.strip():
                texts.append(part)
    return texts, more


def chatgpt_dlp(*, parents: dict[str, list[dict[str, Any]] | None], detect: Callable[..., dict[str, Any]] | None = None, **_: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Each conversation read this pull, its message text checked by the DLP pipeline: one record per conversation that
    holds sensitive data, with what was found (entity types, categories, score) and never the text itself."""

    if detect is None:
        from app.services.sensitive_data_detection_service import detect_sensitive_data as detect
    conversations = parents.get("conversations")
    if conversations is None:
        raise QueryRefusedError("ChatGPT Enterprise: the conversations could not be read, so their messages were not checked.")
    records: list[dict[str, Any]] = []
    for conversation in conversations[:CHATGPT_DLP_MAX_CONVERSATIONS]:
        texts, more = _message_texts(conversation)
        if not texts:
            continue
        user = str(conversation.get("user_email") or conversation.get("user_id") or "")
        result = detect(text_inputs=texts, source="chatgpt_enterprise", destination="chatgpt", user_id=user or None, correlation_id=str(conversation.get("id") or "") or None)
        if not result.get("contains_sensitive"):
            continue
        entity_types = sorted({str(e.get("entity_type")) for e in result.get("entities") or [] if isinstance(e, dict) and e.get("entity_type")})
        records.append(
            {
                "id": f"dlp-{conversation.get('id')}",
                "title": f"Sensitive data in ChatGPT conversation: {str(conversation.get('title') or conversation.get('id') or '')[:200]}",
                "severity": "high",
                "conversation_id": conversation.get("id"),
                "user_email": user,
                "entity_types": ", ".join(entity_types[:20]),
                "sensitive_categories": ", ".join(str(c) for c in (result.get("sensitive_categories") or [])[:20]),
                "confidence_score": round(float(result.get("confidence_score") or 0.0), 3),
                "messages_checked": len(texts),
                "messages_truncated": more,
                "observed_time": conversation.get("observed_time") or "",
            }
        )
    return records, {"complete": True, "newest": None, "oldest": None}


#: The query reads by the name after "custom:" in a SignalMapping's endpoint.
QUERY_READS: dict[str, Callable[..., tuple[list[dict[str, Any]], dict[str, Any]]]] = {
    "sentinel_query": sentinel_query,
    "splunk_search": splunk_search,
    "gcp_audit_logs": gcp_audit_logs,
    "chatgpt_dlp": chatgpt_dlp,
}
