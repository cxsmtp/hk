"""The connectors' shared engine (HK-00.03.36): one HTTP layer (retries, Retry-After, timeouts, the destination policy
on every request and redirect), incremental cursors kept in pull_state, every page of a read, a light health probe,
Test connection with the pull's own parameters, and stable ids for records without one.

The fake vendors are real sockets on 127.0.0.1 (as in tests/test_connector_vendor_e2e.py) and answer as the vendors
do: newest first, 429 with Retry-After, @odata.nextLink pages, limits below what is asked, list keys left out of an
empty answer.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.core.config import settings
from app.services import connector_http, integration_connector_service as ics, outbound_destination_policy
from tests.test_connector_vendor_e2e import _REAL_CLIENT, _ToLocalServer

Route = Callable[["Request"], tuple[int, dict[str, str], Any]]


class Request:
    def __init__(self, method: str, host: str, path: str, query: dict[str, list[str]], headers: Any, body: bytes) -> None:
        self.method, self.host, self.path, self.query, self.headers, self.body = method, host, path, query, headers, body

    def q(self, name: str, default: str = "") -> str:
        return (self.query.get(name) or [default])[0]


class Fake:
    def __init__(self) -> None:
        self.routes: list[tuple[str, str, Route]] = []
        self.requests: list[Request] = []
        self.clients = 0
        self.sleeps: list[float] = []

    def on(self, host: str, prefix: str, route: Route) -> None:
        self.routes.insert(0, (host, prefix, route))

    def paths(self, prefix: str = "") -> list[str]:
        return [f"{r.method} {r.path}?{'&'.join(f'{k}={v[0]}' for k, v in r.query.items())}" for r in self.requests if r.path.startswith(prefix)]


def _handler(fake: Fake):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _go(self) -> None:
            parts = urlsplit(self.path)
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            host = str(self.headers.get("Host") or "").split(":")[0].lower()
            request = Request(self.command, host, parts.path, parse_qs(parts.query, keep_blank_values=True), self.headers, body)
            fake.requests.append(request)
            for route_host, prefix, route in fake.routes:
                if host == route_host and parts.path.startswith(prefix):
                    status, headers, payload = route(request)
                    break
            else:
                status, headers, payload = 404, {}, {"error": "not found"}
            data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            self.send_response(status)
            for key, value in {"Content-Type": "application/json", **headers}.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PATCH = do_DELETE = _go  # noqa: N815

    return Handler


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch):
    state = Fake()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def client_factory(*args: Any, transport: Any = None, timeout: Any = None, **kwargs: Any) -> httpx.Client:
        state.clients += 1
        return _REAL_CLIENT(transport=_ToLocalServer(port), timeout=timeout)

    monkeypatch.setattr(httpx, "Client", client_factory)
    monkeypatch.setattr(connector_http, "_sleep", lambda seconds: state.sleeps.append(seconds))
    monkeypatch.setattr(outbound_destination_policy, "_system_resolver", lambda _h, _p: ("93.184.216.34",))
    monkeypatch.setattr(settings, "outbound_destination_allowlist", "{}")
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


def _policy():
    return ics.build_monitoring_destination_policy()


# ── The HTTP layer ─────────────────────────────────────────────────────────────────────────────────────────────────


def test_a_429_is_tried_again_after_the_retry_after_the_vendor_asks_for(fake: Fake) -> None:
    answers = iter([(429, {"Retry-After": "7"}, {"error": "slow down"}), (503, {}, {}), (200, {}, {"ok": True})])
    fake.on("graph.microsoft.com", "/x", lambda r: next(answers))
    with connector_http.ConnectorHttp(policy=_policy(), source="monitoring:entra_id") as http:
        response = http.get("https://graph.microsoft.com/x")
    assert response.status_code == 200
    assert http.calls == 3
    assert fake.sleeps[0] == 7.0 and 0.5 <= fake.sleeps[1] <= 2.0  # the vendor's wait, then backoff with jitter
    assert fake.clients == 1  # one client for the destination, reused


def test_waits_are_capped_and_reset_headers_in_epoch_time_are_understood() -> None:
    class Answer:
        def __init__(self, headers: dict[str, str]) -> None:
            self.headers = headers

    now = 2_000_000_000.0
    assert connector_http.retry_wait(Answer({"Retry-After": "3600"}), 0, now=now) == 30.0
    assert connector_http.retry_wait(Answer({"X-RateLimit-RetryAfter": str(int(now) + 4)}), 0, now=now) == 4.0
    assert connector_http.retry_wait(Answer({"RateLimit-Reset": "2"}), 0, now=now) == 2.0
    assert connector_http.retry_wait(Answer({}), 3, now=now) <= 8.0


def test_a_post_answered_502_is_not_sent_again_and_gives_up_after_four_tries(fake: Fake) -> None:
    fake.on("graph.microsoft.com", "/post", lambda r: (502, {}, {}))
    fake.on("graph.microsoft.com", "/busy", lambda r: (429, {"Retry-After": "1"}, {}))
    with connector_http.ConnectorHttp(policy=_policy(), source="monitoring:entra_id") as http:
        assert http.post("https://graph.microsoft.com/post", json={}).status_code == 502
        assert http.calls == 1
        assert http.get("https://graph.microsoft.com/busy").status_code == 429
        assert http.calls == 1 + connector_http.MAX_TRIES


def test_a_connection_that_fails_is_tried_again(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    fake.on("graph.microsoft.com", "/x", lambda r: (200, {}, {"ok": True}))
    real = connector_http.request_with_redirect_validation
    failures = iter([httpx.ConnectError("refused")])

    def flaky(*args: Any, **kwargs: Any) -> Any:
        for exc in failures:
            raise exc
        return real(*args, **kwargs)

    monkeypatch.setattr(connector_http, "request_with_redirect_validation", flaky)
    with connector_http.ConnectorHttp(policy=_policy(), source="monitoring:entra_id") as http:
        assert http.get("https://graph.microsoft.com/x").status_code == 200
    assert len(fake.sleeps) == 1


def test_the_destination_policy_still_refuses_a_redirect_elsewhere(fake: Fake) -> None:
    fake.on("graph.microsoft.com", "/moved", lambda r: (302, {"Location": "https://evil.example.net/steal"}, {}))
    with connector_http.ConnectorHttp(policy=_policy(), source="monitoring:entra_id") as http, pytest.raises(Exception) as error:
        http.get("https://graph.microsoft.com/moved")
    assert isinstance(error.value, outbound_destination_policy.OutboundDestinationPolicyError)
    assert "evil.example.net" in str(error.value) or "redirect" in str(error.value).lower()
    assert not [r for r in fake.requests if r.host == "evil.example.net"]


# ── Cursors and paging ─────────────────────────────────────────────────────────────────────────────────────────────


def _graph_token(fake: Fake) -> None:
    fake.on("login.microsoftonline.com", "/", lambda r: (200, {}, {"access_token": "tok", "token_type": "Bearer", "expires_in": 3600}))


def _graph_log(fake: Fake, path: str, field: str, rows: list[dict[str, Any]], page: int = 1000) -> None:
    """A Graph audit log: newest first, $filter on the time field (ge/le), $top capped at 1000, @odata.nextLink.
    As Graph documents for signIn: startswith() is taken on appDisplayName, and refused on resourceDisplayName (eq only)."""

    def route(r: Request) -> tuple[int, dict[str, str], Any]:
        flt = r.q("$filter")
        if "startswith(resourceDisplayName" in flt:
            return 400, {}, {"error": {"code": "BadRequest", "message": "Invalid filter clause: unsupported operator startswith on resourceDisplayName"}}
        prefixes = re.findall(r"startswith\(appDisplayName,'((?:[^']|'')*)'\)", flt)
        flt = re.sub(r" and \(.*\)$", "", flt)
        low = high = None
        for part in flt.split(" and "):
            bits = part.strip().split(" ")
            if len(bits) == 3 and bits[0] == field and bits[1] in {"ge", "gt"}:
                low = bits[2]
            if len(bits) == 3 and bits[0] == field and bits[1] in {"le", "lt"}:
                high = bits[2]
        chosen = sorted(
            (
                x for x in rows
                if (low is None or x[field] >= low) and (high is None or x[field] <= high)
                and (not prefixes or any(str(x.get("appDisplayName") or "").lower().startswith(p.replace("''", "'").lower()) for p in prefixes))
            ),
            key=lambda x: x[field],
            reverse=True,
        )
        top = min(int(r.q("$top", "100")), page)
        skip = int(r.q("$skiptoken", "0"))
        out: dict[str, Any] = {"value": chosen[skip : skip + top]}
        if skip + top < len(chosen):
            query = "&".join(f"{k}={v[0]}" for k, v in r.query.items() if k != "$skiptoken")
            out["@odata.nextLink"] = f"https://graph.microsoft.com{r.path}?{query}&$skiptoken={skip + top}"
        return 200, {}, out

    fake.on("graph.microsoft.com", path, route)


def _signins(n: int, *, start: datetime, step: timedelta, app: str = "Microsoft Teams") -> list[dict[str, Any]]:
    return [{"id": f"s-{start.timestamp():.0f}-{i}", "createdDateTime": (start + step * i).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "appDisplayName": app, "userPrincipalName": f"u{i}@example.com"} for i in range(n)]


ENTRA = {"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app", "client_secret": "s"}  # gitleaks:allow - test value


def _pull(provider: str, state: dict[str, Any] | None, *, config: dict[str, Any] | None = None, secrets: dict[str, Any] | None = None) -> Any:
    return ics.run_provider_pull(provider_key=provider, connector_config=config or {}, secrets=secrets or ENTRA, state=state)


def test_entra_sign_ins_are_read_page_by_page_and_then_from_the_cursor(fake: Fake) -> None:
    _graph_token(fake)
    now = datetime.now(timezone.utc)
    rows = _signins(2500, start=now - timedelta(days=3), step=timedelta(seconds=90))
    _graph_log(fake, "/v1.0/auditLogs/signIns", "createdDateTime", rows)
    _graph_log(fake, "/v1.0/auditLogs/directoryAudits", "activityDateTime", [])
    _graph_log(fake, "/v1.0/auditLogs/provisioning", "activityDateTime", [])
    fake.on("graph.microsoft.com", "/v1.0/servicePrincipals", lambda r: (200, {}, {"value": []}))
    fake.on("graph.microsoft.com", "/v1.0/oauth2PermissionGrants", lambda r: (200, {}, {"value": []}))
    result = _pull("entra_id", {})
    assert result.status == "success", result.error
    signins = [i for i in result.items if i["item_type"] == "signins"]
    # Before: 200 newest records, 4 days of history lost. Now: every sign-in of the window, over three pages.
    assert len(signins) == 2500
    asked = [r for r in fake.requests if r.path.endswith("/signIns")]
    assert len(asked) == 3
    first_filter = asked[0].q("$filter")
    since = datetime.strptime(first_filter.split(" ge ")[1].split(" ")[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert abs((now - since) - timedelta(days=7)) < timedelta(minutes=5)  # the first pull looks back 7 days
    reads = result.state["reads"]
    assert reads and all("since" in entry for entry in reads.values())
    # The next pull reads only what is newer than the cursor (less the overlap).
    rows.extend(_signins(5, start=datetime.now(timezone.utc) - timedelta(minutes=5), step=timedelta(seconds=1), app="ChatGPT"))
    fake.requests.clear()
    again = _pull("entra_id", result.state)
    new_signins = [i for i in again.items if i["item_type"] == "signins"]
    assert 5 <= len(new_signins) < 50
    since2 = [r for r in fake.requests if r.path.endswith("/signIns")][0].q("$filter").split(" ge ")[1].split(" ")[0]
    assert since2 > first_filter.split(" ge ")[1].split(" ")[0]


def test_a_read_that_reaches_its_cap_continues_from_there_at_the_next_pull(fake: Fake) -> None:
    _graph_token(fake)
    now = datetime.now(timezone.utc)
    rows = _signins(2500, start=now - timedelta(days=2), step=timedelta(seconds=60))
    _graph_log(fake, "/v1.0/auditLogs/signIns", "createdDateTime", rows)
    provider = ics.PROVIDERS["entra_id"]
    mapping = replace(next(m for m in provider.signal_mappings if m.signal_key == "signins"), max_records=1000)
    seen: set[str] = set()
    state: dict[str, Any] = {}
    for _ in range(4):
        items: list[dict[str, Any]] = []
        new_state: dict[str, Any] = {}
        policy = _policy()
        with ics.connector_http_session(policy, source="monitoring:entra_id"):
            ics._pull_http_signals(provider, connector_config={}, secrets={}, headers={}, base_url="https://graph.microsoft.com/v1.0", mappings=(mapping,), destination_policy=policy, items=items, errors=[], state=state, new_state=new_state)
        seen.update(i["external_id"] for i in items)
        state = new_state
    # Nothing dropped: the two capped pulls read the newest 2,000, the next ones the rest.
    assert seen == {r["id"] for r in rows}
    entry = next(iter(state["reads"].values()))
    assert "until" not in entry  # caught up


def test_a_list_key_left_out_of_an_empty_answer_is_no_records() -> None:
    assert ics._extract_records({"kind": "admin#reports#activities", "etag": "x"}, "items") == []
    assert ics._extract_records({"resultSizeEstimate": 0}, "messages") == []
    assert ics._extract_records({"value": [{"id": 1}]}, "value") == [{"id": 1}]


def test_usage_buckets_keep_their_id_when_read_again() -> None:
    provider = ics.PROVIDERS["openai"]
    mapping = next(m for m in provider.signal_mappings if m.signal_key == "usage_completions")
    bucket = {"object": "bucket", "start_time": 1765324800, "end_time": 1765411200, "results": [{"object": "organization.usage.completions.result", "input_tokens": 10, "model": "gpt-5", "project_id": "proj_1"}]}
    first = ics._record_item(provider, mapping, ics._flatten([bucket], "results")[0], details={})
    bucket["results"][0]["input_tokens"] = 99  # the day's bucket grew
    second = ics._record_item(provider, mapping, ics._flatten([bucket], "results")[0], details={})
    other = dict(bucket, results=[dict(bucket["results"][0], model="gpt-5-mini")])
    third = ics._record_item(provider, mapping, ics._flatten([other], "results")[0], details={})
    assert first["external_id"] == second["external_id"] != third["external_id"]


# ── Health probe and Test connection ───────────────────────────────────────────────────────────────────────────────


def test_the_health_probe_signs_in_and_reads_one_record_of_the_last_hour(fake: Fake) -> None:
    _graph_token(fake)
    _graph_log(fake, "/v1.0/auditLogs/signIns", "createdDateTime", _signins(50, start=datetime.now(timezone.utc) - timedelta(minutes=30), step=timedelta(seconds=10)))
    ics.check_connector_health(provider_key="entra_id", connector_config={}, secrets=ENTRA)
    reads = [r for r in fake.requests if r.host == "graph.microsoft.com"]
    assert len(reads) == 1 and reads[0].q("$top") == "1"
    since = datetime.strptime(reads[0].q("$filter").split(" ge ")[1].split(" ")[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert datetime.now(timezone.utc) - since < timedelta(hours=1, minutes=5)


def test_the_netskope_health_probe_never_moves_the_pull_iterator(fake: Fake) -> None:
    fake.on("acme.goskope.com", "/api/v2/events/dataexport", lambda r: (200, {}, {"ok": 1, "result": [], "wait_time": 0}))
    ics.check_connector_health(provider_key="netskope", connector_config={"base_url": "https://acme.goskope.com"}, secrets={"api_token": "t"})
    (probe,) = fake.requests
    assert probe.q("operation") != "next" and probe.q("operation").isdigit()
    assert not probe.q("index").startswith("hawkai_")


# ── Netskope: the data-export iterator ─────────────────────────────────────────────────────────────────────────────


def test_netskope_pull_follows_the_iterator_until_a_short_page_waiting_as_told(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ics, "NETSKOPE_PAGE", 100)  # the vendor's 10,000, small for the test
    pages = {"application": [100, "429", 100, 30], "alert": [0], "audit": [0]}
    served: dict[str, int] = {}

    def route(r: Request) -> tuple[int, dict[str, str], Any]:
        kind = r.path.rsplit("/", 1)[-1]
        if r.q("index").startswith("hawkai_") and kind in pages and pages[kind]:
            step = pages[kind].pop(0)
            if step == "429":
                return 429, {"Retry-After": "2", "RateLimit-Remaining": "0", "RateLimit-Reset": "2"}, {"ok": 0, "error": "Too many requests"}
            start = served.get(kind, 0)
            served[kind] = start + step
            return 200, {}, {"ok": 1, "result": [{"_id": f"{kind}-{start + i}", "app": "ChatGPT", "timestamp": 1765300000 + i} for i in range(step)], "wait_time": 3, "timestamp_hwm": 1765300000}
        return 200, {}, {"ok": 1, "result": [], "wait_time": 0}

    fake.on("acme.goskope.com", "/api/v2/events/dataexport", route)
    result = _pull("netskope", {}, config={"tenant": "acme.goskope.com"}, secrets={"api_token": "t"})
    assert result.status == "success", result.error
    # Before: one call per read per pull, 10,000 records at most. Now: until a page is not full.
    assert len([i for i in result.items if i["item_type"] == "events"]) == 230
    calls = [r for r in fake.requests if r.path.endswith("/application")]
    assert [r.q("operation") for r in calls][0].isdigit()  # the first pull starts the index at the lookback time
    assert all(r.q("operation") == "next" for r in calls[1:])
    assert 3.0 in fake.sleeps and 2.0 in fake.sleeps  # wait_time between pages, Retry-After on 429
    fake.requests.clear()
    _pull("netskope", result.state, config={"tenant": "acme.goskope.com"}, secrets={"api_token": "t"})
    assert all(r.q("operation") == "next" for r in fake.requests if r.q("index").startswith("hawkai_"))


# ── SailPoint ──────────────────────────────────────────────────────────────────────────────────────────────────────


def _isc(fake: Fake) -> None:
    fake.on("acme.api.identitynow.com", "/oauth/token", lambda r: (200, {}, {"access_token": "isc", "token_type": "bearer", "expires_in": 749}))
    data = {"/v3/roles": 120, "/v3/public-identities": 300, "/v3/access-request-status": 10}

    def route(r: Request) -> tuple[int, dict[str, str], Any]:
        limit, offset = int(r.q("limit", "250")), int(r.q("offset", "0"))
        cap = 50 if r.path == "/v3/roles" else 250
        if limit > cap:
            return 400, {}, {"detailCode": "400.1 Bad request content", "messages": [{"text": f"limit must be less than or equal to {cap}"}]}
        total = data[r.path]
        return 200, {"X-Total-Count": str(total)}, [{"id": f"{r.path}-{i}", "name": f"n{i}"} for i in range(offset, min(total, offset + limit))]

    for path in data:
        fake.on("acme.api.identitynow.com", path, route)


def test_sailpoint_identity_security_cloud_pages_with_offset_and_roles_at_fifty(fake: Fake) -> None:
    _isc(fake)
    result = _pull("sailpoint", {}, config={"base_url": "https://acme.api.identitynow.com", "api_variant": "identitynow_v3"}, secrets={"client_id": "c", "client_secret": "s"})
    assert result.status == "success", result.error
    counts: dict[str, int] = {}
    for item in result.items:
        counts[item["item_type"]] = counts.get(item["item_type"], 0) + 1
    # Before: /v3/roles?limit=250 was refused (max 50) and only the first 250 identities were read.
    assert counts == {"identities": 300, "access_requests": 10, "role_assignments": 120}


def test_sailpoint_identityiq_scim_pages_with_start_index(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    def route(r: Request) -> tuple[int, dict[str, str], Any]:
        start, count = int(r.q("startIndex", "1")), int(r.q("count", "100"))
        total = 250 if r.path.endswith("/Users") else 0
        rows = [{"id": f"u{i}", "userName": f"user{i}"} for i in range(start, min(total + 1, start + count))]
        return 200, {}, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": total, "startIndex": start, "itemsPerPage": len(rows), "Resources": rows}

    fake.on("iiq.acme.example", "/identityiq/scim/v2/", route)
    monkeypatch.setattr(settings, "outbound_destination_allowlist", json.dumps({"monitoring:sailpoint": ["https://iiq.acme.example"]}))
    result = _pull("sailpoint", {}, config={"base_url": "https://iiq.acme.example/identityiq/scim/v2", "api_variant": "iiq_scim"}, secrets={"username": "u", "password": "p"})
    assert result.status == "success", result.error
    assert len([i for i in result.items if i["item_type"] == "identities"]) == 250
    starts = [r.q("startIndex") for r in fake.requests if r.path.endswith("/Users")]
    assert starts == ["1", "101", "201"]


# ── CyberArk Privilege Cloud ───────────────────────────────────────────────────────────────────────────────────────


def test_cyberark_privilege_cloud_signs_in_at_identity_and_follows_relative_next_links(fake: Fake) -> None:
    def token(r: Request) -> tuple[int, dict[str, str], Any]:
        form = {k: v[0] for k, v in parse_qs(r.body.decode()).items()}
        if form != {"grant_type": "client_credentials", "client_id": "hawk@acme", "client_secret": "pw"}:
            return 400, {}, {"error": "invalid_client"}
        return 200, {}, {"access_token": "platform-token", "token_type": "Bearer", "expires_in": 900}

    def accounts(r: Request) -> tuple[int, dict[str, str], Any]:
        if r.headers.get("Authorization") != "Bearer platform-token":
            return 401, {}, {"ErrorCode": "PASWS013E", "ErrorMessage": "The session token is missing"}
        offset = int(r.q("offset", "0"))
        rows = [{"id": f"a{i}", "name": f"acct{i}", "safeName": "AI-Keys"} for i in range(offset, min(5, offset + 2))]
        body: dict[str, Any] = {"value": rows, "count": 5}
        if offset + 2 < 5:
            body["nextLink"] = f"api/Accounts?offset={offset + 2}&limit=2"  # relative, as Privilege Cloud answers
        return 200, {}, body

    fake.on("abc1234.id.cyberark.cloud", "/oauth2/platformtoken", token)
    fake.on("acme.privilegecloud.cyberark.cloud", "/PasswordVault/api/Accounts", accounts)
    fake.on("acme.privilegecloud.cyberark.cloud", "/PasswordVault/API/Accounts", accounts)
    fake.on("acme.privilegecloud.cyberark.cloud", "/PasswordVault/API/Safes", lambda r: (200, {}, {"value": [{"safeName": "AI-Keys", "safeUrlId": "AI-Keys"}], "count": 1}))
    config = {"cyberark_variant": "privilege_cloud", "base_url": "https://acme.privilegecloud.cyberark.cloud", "identity_tenant_url": "https://abc1234.id.cyberark.cloud"}
    result = _pull("cyberark", {}, config=config, secrets={"client_id": "hawk@acme", "client_secret": "pw"})
    assert result.status == "success", result.error
    assert len([i for i in result.items if i["item_type"] == "accounts"]) == 5
    assert [r.path for r in fake.requests if "ccounts" in r.path][1] == "/PasswordVault/api/Accounts"
    with pytest.raises(ValueError):
        ics.cyberark_identity_url({"identity_tenant_url": "https://evil.example.com"})


# ── CrowdStrike ────────────────────────────────────────────────────────────────────────────────────────────────────


def test_crowdstrike_counts_the_next_offset_itself_and_stays_within_ten_thousand(fake: Fake) -> None:
    fake.on("api.crowdstrike.com", "/oauth2/token", lambda r: (201, {}, {"access_token": "cs", "expires_in": 1799}))
    total = 1200

    def query(r: Request) -> tuple[int, dict[str, str], Any]:
        offset, limit = int(r.q("offset", "0")), int(r.q("limit", "100"))
        if offset + limit > 10000:
            return 400, {}, {"errors": [{"code": 400, "message": "offset + limit must be <= 10000"}]}
        ids = [f"cid:alert-{i}" for i in range(offset, min(total, offset + limit))]
        # meta.pagination.offset here is where the next page starts: read as "this page's offset", pages are skipped.
        return 200, {}, {"meta": {"pagination": {"offset": offset + len(ids), "limit": limit, "total": total}}, "resources": ids, "errors": []}

    def entities(r: Request) -> tuple[int, dict[str, str], Any]:
        ids = json.loads(r.body)["composite_ids"]
        return 200, {}, {"resources": [{"composite_id": i, "id": i, "created_timestamp": "2026-12-09T10:00:00.123456789Z", "severity_name": "High"} for i in ids]}

    fake.on("api.crowdstrike.com", "/alerts/queries/alerts/v2", query)
    fake.on("api.crowdstrike.com", "/alerts/entities/alerts/v2", entities)
    fake.on("api.crowdstrike.com", "/incidents/", lambda r: (200, {}, {"meta": {"pagination": {"offset": 0, "limit": 500, "total": 0}}, "resources": []}))
    fake.on("api.crowdstrike.com", "/devices/", lambda r: (200, {}, {"meta": {"pagination": {"offset": 0, "limit": 500, "total": 0}}, "resources": []}))
    result = _pull("crowdstrike", {}, config={"cloud": "us-1"}, secrets={"client_id": "c", "client_secret": "s"})
    assert result.status == "success", result.error
    assert len({i["external_id"] for i in result.items if i["item_type"] == "detects"}) == total
    offsets = [r.q("offset", "0") for r in fake.requests if r.path == "/alerts/queries/alerts/v2"]
    assert offsets == ["0", "500", "1000"]
    first = next(r for r in fake.requests if r.path == "/alerts/queries/alerts/v2")
    assert first.q("sort") == "created_timestamp.asc" and ">=" in first.q("filter")
    url = "https://api.crowdstrike.com/alerts/queries/alerts/v2?limit=500&offset=9500"
    mapping = ics.PROVIDERS["crowdstrike"].signal_mappings[0]
    assert ics._next_page_url(mapping, url, {"meta": {"pagination": {"total": 50000}}}, 500) is None


# ── Fortinet ───────────────────────────────────────────────────────────────────────────────────────────────────────


def _self_signed_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fw.acme.example")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_fortinet_reads_the_chosen_log_device_and_trusts_only_its_own_certificate(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    import ssl

    monkeypatch.setattr(settings, "outbound_destination_allowlist", json.dumps({"monitoring:fortinet": ["https://fw.acme.example:10443"]}))
    recent = int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp())
    fake.on("fw.acme.example", "/api/v2/", lambda r: (200, {}, {"http_status": 200, "results": [{"id": 1, "app": "ChatGPT", "eventtime": recent}], "status": "success"}))
    verifies: list[Any] = []
    real_session = ics.connector_http_session

    def spy(policy: Any, *, source: str, verify: Any = True) -> Any:
        verifies.append(verify)
        return real_session(policy, source=source, verify=verify)

    monkeypatch.setattr(ics, "connector_http_session", spy)
    pem = _self_signed_pem()
    config = {"base_url": "https://fw.acme.example:10443", "log_device": "disk", "ca_certificate": pem}
    result = _pull("fortinet", {}, config=config, secrets={"access_token": "k"})
    assert result.status == "success", result.error
    assert {r.path for r in fake.requests} >= {"/api/v2/log/disk/event/system", "/api/v2/log/disk/app-ctrl"}
    assert {i["item_type"] for i in result.items} >= {"app_control_logs", "events"}
    (context,) = verifies
    assert isinstance(context, ssl.SSLContext) and context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert len(context.get_ca_certs()) == 1  # only the pasted certificate, not the public roots
    with pytest.raises(ValueError):
        ics._connector_verify(ics.PROVIDERS["fortinet"], {"ca_certificate": "not a certificate"})
    # Still the destination policy: an address not allowed is refused, certificate or not.
    with pytest.raises(Exception):
        ics.validate_monitoring_connector_destination(provider_key="fortinet", connector_config={"base_url": "https://other.acme.example", "ca_certificate": pem})


def test_fortinet_logs_page_back_to_the_last_pull_and_keep_each_record_once(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    """HK-00.03.74: FortiOS answers newest first (start/rows, no time filter): the read pages until it reaches before
    its window, keeps the window's records, and the next pull starts where this one ended (5 minutes of overlap,
    each record one item by eventtime, logid, device and session)."""

    monkeypatch.setattr(settings, "outbound_destination_allowlist", json.dumps({"monitoring:fortinet": ["https://fw.acme.example"]}))
    now = datetime.now(timezone.utc)
    # 1,200 app-control records a minute apart, newest first, eventtime in nanoseconds (FortiOS 6.2+).
    logs = [{"logid": "1059028704", "devid": "FGT60F", "sessionid": 9000 + i, "app": "ChatGPT", "eventtime": str(int((now - timedelta(minutes=1 + i)).timestamp() * 10**9))} for i in range(1200)]

    def app_ctrl(r: Request) -> tuple[int, dict[str, str], Any]:
        start, rows = int(r.q("start", "0")), int(r.q("rows", "500"))
        return 200, {}, {"http_status": 200, "results": logs[start : start + rows], "session_id": 77, "status": "success"}

    fake.on("fw.acme.example", "/api/v2/log/memory/app-ctrl", app_ctrl)
    fake.on("fw.acme.example", "/api/v2/log/memory/event/system", lambda r: (200, {}, {"results": [{"logid": "0100032001", "date": now.strftime("%Y-%m-%d"), "time": (now - timedelta(minutes=2)).strftime("%H:%M:%S"), "tz": "+0000", "devid": "FGT60F"}]}))
    fake.on("fw.acme.example", "/api/v2/cmdb/", lambda r: (200, {}, {"results": [{"policyid": 1, "name": "allow-web"}]}))
    config = {"base_url": "https://fw.acme.example", "log_device": "memory", "lookback_days": 1}
    first = _pull("fortinet", {}, config=config, secrets={"access_token": "k"})
    assert first.status == "success", first.error
    apps = [i for i in first.items if i["item_type"] == "app_control_logs"]
    assert len(apps) == 1200 and len({i["external_id"] for i in apps}) == 1200  # under a day: all of them, each once
    starts = [r.q("start") for r in fake.requests if r.path.endswith("/app-ctrl")]
    assert starts == ["0", "500", "1000"]
    assert [r.q("session_id") for r in fake.requests if r.path.endswith("/app-ctrl")][1:] == ["77", "77"]
    assert [i for i in first.items if i["item_type"] == "events"]  # date + time + tz is a time too

    # Three new records arrive; the next pull reads one page and stops at the records it already has.
    for i in range(3):
        logs.insert(0, {"logid": "1059028704", "devid": "FGT60F", "sessionid": 100 + i, "app": "Claude", "eventtime": str(int((datetime.now(timezone.utc) - timedelta(seconds=10 + i)).timestamp() * 10**9))})
    fake.requests.clear()
    second = _pull("fortinet", first.state, config=config, secrets={"access_token": "k"})
    assert second.status == "success", second.error
    again = [i for i in second.items if i["item_type"] == "app_control_logs"]
    assert {i["external_id"] for i in again} >= {i["external_id"] for i in again if "Claude" in str(i)}
    assert 3 <= len(again) <= 10  # the new ones and the 5-minute overlap, not the 1,200 before
    assert [r.q("start") for r in fake.requests if r.path.endswith("/app-ctrl")] == ["0"]
    assert ics.fortios_time({"eventtime": "1765300000"}) == datetime.fromtimestamp(1765300000, tz=timezone.utc)
    assert ics.fortios_time({"eventtime": "1765300000123456"}).year == ics.fortios_time({"eventtime": "1765300000"}).year
    assert ics.fortios_time({"date": "2026-12-01", "time": "10:00:00", "tz": "+0100"}) == datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    assert ics.fortios_time({}) is None


def test_cyberark_reads_account_changes_since_the_last_pull(fake: Fake) -> None:
    fake.on("abc1234.id.cyberark.cloud", "/oauth2/platformtoken", lambda r: (200, {}, {"access_token": "platform-token", "token_type": "Bearer", "expires_in": 900}))
    since_seen: list[str] = []

    def accounts(r: Request) -> tuple[int, dict[str, str], Any]:
        flt = r.q("filter")
        if flt:
            since_seen.append(flt)
            return 200, {}, {"value": [{"id": "a9", "name": "openai-key", "safeName": "AI-Keys", "categoryModificationTime": int(datetime.now(timezone.utc).timestamp()) - 60}], "count": 1}
        return 200, {}, {"value": [{"id": f"a{i}", "name": f"acct{i}", "safeName": "AI-Keys"} for i in range(3)], "count": 3}

    fake.on("acme.privilegecloud.cyberark.cloud", "/PasswordVault/API/Accounts", accounts)
    fake.on("acme.privilegecloud.cyberark.cloud", "/PasswordVault/API/Safes", lambda r: (200, {}, {"value": [{"safeName": "AI-Keys"}], "count": 1}))
    config = {"cyberark_variant": "privilege_cloud", "base_url": "https://acme.privilegecloud.cyberark.cloud", "identity_tenant_url": "https://abc1234.id.cyberark.cloud", "lookback_days": 2}
    secrets = {"client_id": "hawk@acme", "client_secret": "pw"}
    first = _pull("cyberark", {}, config=config, secrets=secrets)
    assert first.status == "success", first.error
    assert [i["external_id"] for i in first.items if i["item_type"] == "account_changes"] == ["a9"]
    assert len([i for i in first.items if i["item_type"] == "accounts"]) == 3
    first_since = int(since_seen[0].split("gte ")[1])
    assert abs(first_since - (datetime.now(timezone.utc) - timedelta(days=2)).timestamp()) < 120
    second = _pull("cyberark", first.state, config=config, secrets=secrets)
    assert second.status == "success", second.error
    # From where the last read ended (less 5 minutes), not the lookback again.
    assert int(since_seen[1].split("gte ")[1]) > first_since + 86400


def test_renamed_reads_keep_their_modules_and_name_what_they_read() -> None:
    assert ics.modules_for_signal("zscaler", "network.zscaler.url_filtering_rules") == ics.modules_for_signal("zscaler", "network.zscaler.audit_logs") != []
    assert ics.modules_for_signal("fortinet", "network.fortinet.app_control_logs")
    keys = {p: [m.signal_key for m in ics.PROVIDERS[p].signal_mappings] for p in ("teams", "office_apps", "power_platform", "zscaler", "fortinet")}
    assert "chat_messages" not in keys["teams"] and "sensitive_content_signal" not in keys["office_apps"]
    assert "audit_logs" not in keys["zscaler"] and "interfaces" not in keys["fortinet"]
    # HK-00.03.74: Outlook, the Office apps and Power Platform read their own audit records (Purview), not Entra
    # sign-in or directory logs under their names.
    for provider in ("outlook", "office_apps", "power_platform"):
        reads = ics.PROVIDERS[provider].signal_mappings
        assert reads and all(m.endpoint == "custom:purview_audit" for m in reads), provider
        assert all((provider, m.signal_key) in ics.PURVIEW_READS for m in reads), provider


# ── AWS ────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _aws_fake(fake: Fake, monkeypatch: pytest.MonkeyPatch, *, events_per_region: int = 120) -> dict[str, Any]:
    from app.services import aws_connector_service

    seen: dict[str, Any] = {"throttled": False, "keys": []}
    now = datetime.now(timezone.utc)

    def sts(r: Request) -> tuple[int, dict[str, str], Any]:
        form = {k: v[0] for k, v in parse_qs(r.body.decode()).items()}
        if form.get("Action") != "AssumeRole" or form.get("ExternalId") != "ext-123" or not form.get("RoleArn", "").endswith(":role/HawkAIRead"):
            return 403, {"Content-Type": "text/xml"}, b"<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized to perform sts:AssumeRole</Message></Error></ErrorResponse>"
        xml = ("<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials>"
               "<AccessKeyId>ASIAROLE</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-token</SessionToken>"
               "<Expiration>2026-12-10T12:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>")
        return 200, {"Content-Type": "text/xml"}, xml.encode()

    def cloudtrail(r: Request) -> tuple[int, dict[str, str], Any]:
        seen["keys"].append(str(r.headers.get("Authorization") or "").split("Credential=")[1].split("/")[0])
        if not seen["throttled"]:
            seen["throttled"] = True
            return 400, {"Content-Type": "application/x-amz-json-1.1"}, {"__type": "ThrottlingException", "message": "Rate exceeded"}
        request = json.loads(r.body)
        region = r.host.split(".")[1]
        rows = []
        for i in range(events_per_region):
            when = now - timedelta(minutes=1 + i * 5)
            if request["StartTime"] <= when.timestamp() <= request["EndTime"]:
                detail = {"eventType": "AwsApiCall", "eventName": "InvokeModelWithResponseStream", "awsRegion": region}
                rows.append({"EventId": f"{region}-{i}", "EventName": "InvokeModelWithResponseStream", "EventTime": when.timestamp(), "EventSource": "bedrock.amazonaws.com", "CloudTrailEvent": json.dumps(detail)})
                # The stream's completion record: same eventName, eventType AwsServiceEvent.
                service = dict(detail, eventType="AwsServiceEvent", serviceEventDetails={"parentRequestId": f"{region}-{i}"})
                rows.append({"EventId": f"{region}-{i}-done", "EventName": "InvokeModelWithResponseStream", "EventTime": when.timestamp(), "EventSource": "bedrock.amazonaws.com", "CloudTrailEvent": json.dumps(service)})
        start = int(request.get("NextToken") or 0)
        page = rows[start : start + request["MaxResults"]]
        body: dict[str, Any] = {"Events": page}
        if start + request["MaxResults"] < len(rows):
            body["NextToken"] = str(start + request["MaxResults"])
        return 200, {"Content-Type": "application/x-amz-json-1.1"}, body

    for region in ("us-east-1", "eu-west-1"):
        fake.on(f"sts.{region}.amazonaws.com", "/", sts)
        fake.on(f"cloudtrail.{region}.amazonaws.com", "/", cloudtrail)
        fake.on(f"bedrock.{region}.amazonaws.com", "/logging", lambda r: (200, {}, {"loggingConfig": {}}))
        fake.on(f"bedrock.{region}.amazonaws.com", "/guardrails", lambda r: (200, {}, {"guardrails": []}))
    fake.on("iam.amazonaws.com", "/", lambda r: (200, {"Content-Type": "text/xml"}, b"<ListRolesResponse><ListRolesResult><Roles/><IsTruncated>false</IsTruncated></ListRolesResult></ListRolesResponse>"))
    ticks = iter(range(0, 1_000_000))
    monkeypatch.setattr(aws_connector_service, "_clock", lambda: next(ticks) * 0.1)  # each call 0.1 s after the previous
    return seen


AWS_SECRETS = {"access_key_id": "AKIAHAWK", "secret_access_key": "s"}  # gitleaks:allow - test value
AWS_CONFIG = {"region": "us-east-1, eu-west-1", "role_arn": "arn:aws:iam::123456789012:role/HawkAIRead", "external_id": "ext-123"}


def test_aws_assumes_the_role_reads_each_region_paced_and_counts_streams_once(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _aws_fake(fake, monkeypatch)
    result = _pull("aws", {}, config=AWS_CONFIG, secrets=AWS_SECRETS)
    assert result.status == "success", result.error
    bedrock = [i for i in result.items if i["item_type"] == "bedrock_events"]
    # Before: one region, and each streamed call counted twice (its AwsServiceEvent completion too).
    assert len(bedrock) == 240 and not any(i["external_id"].endswith("-done") for i in bedrock)
    assert {i["details"].get("awsRegion") for i in bedrock} == {"us-east-1", "eu-west-1"}
    assert set(seen["keys"]) == {"ASIAROLE"}  # every read signed with the assumed role's credentials
    # The throttled call was tried again; LookupEvents calls in a region were spaced to 2 a second.
    assert seen["throttled"] and any(0.3 <= s <= 0.5 for s in fake.sleeps)
    assert set(result.state["aws"]["reads"]) == {"us-east-1|all", "us-east-1|bedrock.amazonaws.com", "eu-west-1|all", "eu-west-1|bedrock.amazonaws.com"}
    fake.requests.clear()
    again = _pull("aws", result.state, config=AWS_CONFIG, secrets=AWS_SECRETS)
    assert again.status == "success"
    first = json.loads(next(r for r in fake.requests if r.host.startswith("cloudtrail.")).body)
    assert first["StartTime"] > (datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()  # from the cursor


def test_aws_test_connection_reads_once_each_and_does_not_pull(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    _aws_fake(fake, monkeypatch)
    steps = ics.aws_test_steps(AWS_SECRETS, AWS_CONFIG, destination_policy=_policy())
    assert all(step["ok"] for step in steps), steps
    lookups = [json.loads(r.body) for r in fake.requests if r.host.startswith("cloudtrail.")]
    assert lookups and all(body["MaxResults"] == 1 and "StartTime" in body and "NextToken" not in body for body in lookups)
    assert len([r for r in fake.requests if r.host.startswith("cloudtrail.")]) <= 2 * 2 + 1  # one per read and region (+ one throttled)
    wrong = dict(AWS_CONFIG, external_id="nope")
    (step,) = ics.aws_test_steps(AWS_SECRETS, wrong, destination_policy=_policy())
    assert not step["ok"] and "sts:AssumeRole" in step["message"]


# ── Akamai: EdgeGrid ───────────────────────────────────────────────────────────────────────────────────────────────

#: Akamai's own EdgeGrid test vectors (github.com/akamai/AkamaiOPEN-edgegrid-python, akamai/edgegrid/test/testcases.json
#: and testdata.json): dummy credentials, a fixed timestamp and nonce, and the Authorization header each must give.
EG_HOST = "akaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net"
EG_PREFIX = "EG1-HMAC-SHA256 client_token=akab-client-token-xxx-xxxxxxxxxxxxxxxx;access_token=akab-access-token-xxx-xxxxxxxxxxxxxxxx;timestamp=20140321T19:34:21+0000;nonce=nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx;"  # gitleaks:allow - Akamai's public test vector


def test_edgegrid_signatures_match_akamais_test_vectors() -> None:
    auth = ics.EdgeGridAuth(
        client_token="akab-client-token-xxx-xxxxxxxxxxxxxxxx",  # gitleaks:allow - Akamai's public test vector
        client_secret="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=",  # gitleaks:allow - Akamai's public test vector
        access_token="akab-access-token-xxx-xxxxxxxxxxxxxxxx",  # gitleaks:allow - Akamai's public test vector
    )
    fixed = {"timestamp": "20140321T19:34:21+0000", "nonce": "nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"}
    assert auth.header("GET", f"https://{EG_HOST}/", **fixed) == EG_PREFIX + "signature=tL+y4hxyHxgWVD30X3pWnGKHcPzmrIF+LThiAOhMxYU="
    assert auth.header("GET", f"https://{EG_HOST}/testapi/v1/t1?p1=1&p2=2", **fixed) == EG_PREFIX + "signature=hKDH1UlnQySSHjvIcZpDMbQHihTQ0XyVAKZaApabdeA="
    assert auth.header("POST", f"https://{EG_HOST}/testapi/v1/t3", b"datadatadatadatadatadatadatadata", **fixed) == EG_PREFIX + "signature=hXm4iCxtpN22m4cbZb4lVLW5rhX8Ca82vCFqXzSTPe4="


def test_akamai_reads_configs_policies_and_siem_events_signed_with_edgegrid(fake: Fake) -> None:
    host = "akab-hawk.luna.akamaiapis.net"

    def signed(route: Route) -> Route:
        def check(r: Request) -> tuple[int, dict[str, str], Any]:
            if not str(r.headers.get("Authorization") or "").startswith("EG1-HMAC-SHA256 client_token=ct;access_token=at;timestamp="):
                return 401, {}, {"type": "https://problems.luna.akamaiapis.net/-/pep-authn/deny", "title": "Not authorized"}
            return route(r)

        return check

    events = [{"httpMessage": {"start": str(int(datetime.now(timezone.utc).timestamp()) - 60 * i), "host": "api.acme.example", "path": "/v1/chat"}, "attackData": {"configId": "14227", "rules": "OWASP"}} for i in range(3)]
    ndjson = ("\n".join(json.dumps(e) for e in events) + "\n" + json.dumps({"total": 3, "offset": "0d6c-abc", "limit": 10000})).encode()
    fake.on(host, "/appsec/v1/configs", signed(lambda r: (200, {}, {"configurations": [{"id": 14227, "name": "Web", "latestVersion": 4, "productionVersion": 3}]})))
    fake.on(host, "/appsec/v1/configs/14227/versions/4/security-policies", signed(lambda r: (200, {}, {"configId": 14227, "version": 4, "policies": [{"policyId": "PL_1", "policyName": "API policy"}]})))
    fake.on(host, "/siem/v1/configs/14227", signed(lambda r: (200, {"Content-Type": "application/json"}, ndjson)))
    secrets = {"client_token": "ct", "client_secret": "cs", "access_token": "at"}  # gitleaks:allow - test values
    result = _pull("akamai", {}, config={"base_url": f"https://{host}", "siem_config_id": "14227"}, secrets=secrets)
    assert result.status == "success", result.error
    counts: dict[str, int] = {}
    for item in result.items:
        counts[item["item_type"]] = counts.get(item["item_type"], 0) + 1
    assert counts == {"appsec_configs": 1, "appsec_policies": 1, "appsec_events": 3}
    siem = next(r for r in fake.requests if r.path.startswith("/siem/"))
    assert int(siem.q("from")) >= datetime.now(timezone.utc).timestamp() - 12 * 3600  # SIEM takes 12 hours back at most


# ── Purview audit and inventories ──────────────────────────────────────────────────────────────────────────────────


def test_an_ai_app_named_only_in_resource_display_name_is_still_read(fake: Fake) -> None:
    """Graph takes startswith() on appDisplayName only (resourceDisplayName: eq), so the AI sign-in reads are not
    narrowed at the server: every sign-in of the window is read, every page, and the AI apps are kept here on both."""

    _graph_token(fake)
    now = datetime.now(timezone.utc)
    rows = _signins(1500, start=now - timedelta(days=2), step=timedelta(seconds=60))  # Microsoft Teams: not AI
    rows.append({"id": "edge-aoai", "createdDateTime": (now - timedelta(days=1, minutes=7)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "appDisplayName": "Microsoft Edge", "resourceDisplayName": "Azure OpenAI", "userPrincipalName": "a@example.com"})
    rows.append({"id": "chatgpt", "createdDateTime": (now - timedelta(days=1, minutes=9)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "appDisplayName": "ChatGPT", "resourceDisplayName": "Microsoft Graph", "userPrincipalName": "b@example.com"})
    _graph_log(fake, "/v1.0/auditLogs/signIns", "createdDateTime", rows)
    _graph_log(fake, "/v1.0/auditLogs/directoryAudits", "activityDateTime", [])
    fake.on("graph.microsoft.com", "/v1.0/sites", lambda r: (200, {}, {"value": []}))
    fake.on("graph.microsoft.com", "/v1.0/security/auditLog/queries", lambda r: (201, {}, {"id": "q1", "status": "notStarted"}) if r.method == "POST" else (200, {}, {"value": []}))
    result = _pull("microsoft_365", {})
    ai = {i["external_id"] for i in result.items if i["item_type"] == "ai_usage"}
    assert "edge-aoai" in ai  # matched on resourceDisplayName only
    assert "chatgpt" in ai
    assert len(ai) == 2  # the Teams sign-ins are read but not kept
    signins = [r for r in fake.requests if r.path.endswith("/signIns")]
    assert signins and all("startswith(" not in r.q("$filter") for r in signins)
    assert len(signins) == 2  # 1,502 sign-ins: both pages of the window, read once for every sign-in read


def test_purview_reads_every_page_of_a_query_and_asks_the_next_from_where_it_ended(fake: Fake) -> None:
    _graph_token(fake)
    for path in ("/v1.0/auditLogs/signIns", "/v1.0/auditLogs/directoryAudits"):
        _graph_log(fake, path, "createdDateTime" if "signIns" in path else "activityDateTime", [])
    fake.on("graph.microsoft.com", "/v1.0/sites", lambda r: (200, {}, {"value": []}))
    end = datetime.now(timezone.utc) - timedelta(minutes=20)
    queries = [{"id": "q1", "displayName": f"Hawk AI AI interactions {end:%Y-%m-%dT%H:%M:%SZ}", "status": "succeeded", "filterStartDateTime": "2026-12-01T00:00:00Z", "filterEndDateTime": end.strftime("%Y-%m-%dT%H:%M:%SZ")}]
    created: list[dict[str, Any]] = []

    def listing(r: Request) -> tuple[int, dict[str, str], Any]:
        if r.method == "POST":
            body = json.loads(r.body)
            created.append(body)
            return 201, {}, {"id": f"q{len(queries) + 1}", "status": "notStarted", **body}
        if "/records" in r.path:
            skip = int(r.q("$skiptoken", "0"))
            rows = [{"id": f"rec-{i}", "operation": "CopilotInteraction", "createdDateTime": end.strftime("%Y-%m-%dT%H:%M:%SZ")} for i in range(skip, min(2500, skip + 1000))]
            out: dict[str, Any] = {"value": rows}
            if skip + 1000 < 2500:
                out["@odata.nextLink"] = f"https://graph.microsoft.com{r.path}?$top=1000&$skiptoken={skip + 1000}"
            return 200, {}, out
        return 200, {}, {"value": queries}

    fake.on("graph.microsoft.com", "/v1.0/security/auditLog/queries", listing)
    result = _pull("microsoft_365", {})
    assert len([i for i in result.items if i["item_type"] == "purview_audit"]) == 2500  # before: 5,000 max, 1 day
    first = datetime.strptime(created[0]["filterStartDateTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert abs(first - (end - timedelta(minutes=15))) < timedelta(minutes=1)  # from where the finished query ended
    assert result.state["purview"]["done_id"] == "q1"
    fake.requests.clear()
    again = _pull("microsoft_365", result.state)
    assert not [i for i in again.items if i["item_type"] == "purview_audit"]  # q1 is not read twice
    assert not [r for r in fake.requests if "/records" in r.path]


def test_office_apps_and_power_platform_read_their_own_purview_records(fake: Fake) -> None:
    """HK-00.03.74: each read is a Purview audit query of its own (operation and service filters); Copilot
    interactions are kept only for the app they happened in; a record read twice (the 15-minute overlap) is kept once."""

    _graph_token(fake)
    end = datetime.now(timezone.utc) - timedelta(minutes=20)
    stamp = end.strftime("%Y-%m-%dT%H:%M:%SZ")
    copilot = [
        {"id": "c-word", "operation": "CopilotInteraction", "createdDateTime": stamp, "auditData": {"CopilotEventData": {"AppHost": "Word"}}},
        {"id": "c-teams", "operation": "CopilotInteraction", "createdDateTime": stamp, "auditData": {"CopilotEventData": {"AppHost": "Teams"}}},
        {"id": "c-studio", "operation": "CopilotInteraction", "createdDateTime": stamp, "auditData": {"CopilotEventData": {"AppHost": "Copilot Studio"}}},
        {"id": "c-word", "operation": "CopilotInteraction", "createdDateTime": stamp, "auditData": {"CopilotEventData": {"AppHost": "Word"}}},
    ]
    by_signal = {
        "copilot_usage": copilot,
        "document_activity": [{"id": "d-1", "operation": "AnonymousLinkCreated", "service": "SharePoint", "createdDateTime": stamp}],
        "sensitive_content": [{"id": "dlp-1", "operation": "DLPRuleMatch", "createdDateTime": stamp}],
        "usage": [{"id": "pa-1", "operation": "LaunchPowerApp", "service": "PowerApps", "createdDateTime": stamp}],
        "flow_activity": [{"id": "fl-1", "operation": "CreateFlow", "service": "MicrosoftFlow", "createdDateTime": stamp}],
        "ai_workflow_risk": copilot,
    }
    created: list[dict[str, Any]] = []

    def queries(r: Request) -> tuple[int, dict[str, str], Any]:
        if r.method == "POST":
            created.append(json.loads(r.body))
            return 201, {}, {"id": "new", "status": "notStarted"}
        if "/records" in r.path:
            return 200, {}, {"value": by_signal[r.path.split("/queries/")[1].split("/")[0].split(".")[1]]}
        listing = [
            {"id": f"{provider}.{key}", "displayName": f"Hawk AI {provider} {key} {stamp}", "status": "succeeded", "filterEndDateTime": stamp}
            for provider, keys in (("office_apps", ("copilot_usage", "document_activity", "sensitive_content")), ("power_platform", ("usage", "flow_activity", "ai_workflow_risk")))
            for key in keys
        ]
        return 200, {}, {"value": listing}

    fake.on("graph.microsoft.com", "/v1.0/security/auditLog/queries", queries)
    office = _pull("office_apps", {})
    kept = {(i["item_type"], i["external_id"]) for i in office.items}
    assert ("copilot_usage", "c-word") in kept and ("copilot_usage", "c-teams") not in kept and ("copilot_usage", "c-studio") not in kept
    assert len([i for i in office.items if i["item_type"] == "copilot_usage"]) == 1  # c-word read twice, kept once
    assert ("document_activity", "d-1") in kept and ("sensitive_content", "dlp-1") in kept
    assert {key for key in office.state if key.startswith("purview:")} == {"purview:copilot_usage", "purview:document_activity", "purview:sensitive_content"}
    bodies = {b["displayName"].rsplit(" ", 1)[0]: b for b in created}
    assert bodies["Hawk AI office_apps copilot_usage"]["operationFilters"] == ["CopilotInteraction"]
    assert bodies["Hawk AI office_apps document_activity"]["serviceFilters"] == ["SharePoint", "OneDrive"]
    assert "serviceFilters" not in bodies["Hawk AI office_apps sensitive_content"]
    # No sign-in or directory log is read under the Office apps' name any more.
    assert not [r for r in fake.requests if "/auditLogs/" in r.path]

    created.clear()
    power = _pull("power_platform", {})
    kept = {(i["item_type"], i["external_id"]) for i in power.items}
    assert ("ai_workflow_risk", "c-studio") in kept and ("ai_workflow_risk", "c-word") not in kept
    assert ("usage", "pa-1") in kept and ("flow_activity", "fl-1") in kept
    bodies = {b["displayName"].rsplit(" ", 1)[0]: b for b in created}
    assert bodies["Hawk AI power_platform flow_activity"]["serviceFilters"] == ["MicrosoftFlow"]
    assert "operationFilters" not in bodies["Hawk AI power_platform usage"]


def test_inventories_follow_every_page(fake: Fake) -> None:
    _graph_token(fake)

    def grants(r: Request) -> tuple[int, dict[str, str], Any]:
        skip = int(r.q("$skiptoken", "0"))
        out: dict[str, Any] = {"value": [{"id": f"g{i}", "clientId": "c", "scope": "Mail.Read"} for i in range(skip, min(1500, skip + 100))]}
        if skip + 100 < 1500:
            out["@odata.nextLink"] = f"https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999&$skiptoken={skip + 100}"
        return 200, {}, out

    fake.on("graph.microsoft.com", "/v1.0/oauth2PermissionGrants", grants)
    provider = ics.PROVIDERS["entra_id"]
    mapping = next(m for m in provider.signal_mappings if m.signal_key == "oauth_grants")
    with ics.connector_http_session(_policy(), source="monitoring:entra_id") as http:
        rows = ics._fetch_records(provider, mapping, url="https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999", headers={}, destination_policy=http.policy)
    assert len(rows) == 1500  # before: 200


# ── Zoom and Google Meet (HK-00.03.74) ─────────────────────────────────────────────────────────────────────────────


ZOOM = {"client_secret": "zs"}
ZOOM_CONFIG = {"account_id": "acct-1", "client_id": "zc"}


def _zoom_token(fake: Fake) -> list[Request]:
    import base64

    seen: list[Request] = []

    def token(r: Request) -> tuple[int, dict[str, str], Any]:
        seen.append(r)
        form = {k: v[0] for k, v in parse_qs(r.body.decode()).items()}
        if r.headers.get("Authorization") != "Basic " + base64.b64encode(b"zc:zs").decode() or form != {"grant_type": "account_credentials", "account_id": "acct-1"}:
            return 400, {}, {"reason": "Invalid client_id or client_secret", "error": "invalid_client"}
        return 200, {}, {"access_token": "zoom-token", "token_type": "bearer", "expires_in": 3600}

    fake.on("zoom.us", "/oauth/token", token)
    return seen


def test_zoom_signs_in_with_the_connectors_own_server_to_server_app_and_reads_from_its_cursor(fake: Fake) -> None:
    tokens = _zoom_token(fake)
    now = datetime.now(timezone.utc)

    def paged(key: str, rows: list[dict[str, Any]]) -> Route:
        def route(r: Request) -> tuple[int, dict[str, str], Any]:
            if r.headers.get("Authorization") != "Bearer zoom-token":
                return 401, {}, {"code": 124, "message": "Invalid access token."}
            start = int(r.q("next_page_token", "0") or 0)
            page = rows[start : start + 2]
            nxt = str(start + 2) if start + 2 < len(rows) else ""
            return 200, {}, {key: page, "next_page_token": nxt, "page_size": 2}

        return route

    meetings = [{"uuid": f"m{i}==", "id": 100 + i, "topic": f"Standup {i}", "end_time": (now - timedelta(hours=i + 1)).strftime("%Y-%m-%dT%H:%M:%SZ"), "has_recording": True} for i in range(5)]
    ops = [{"time": (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"), "operator": "admin@acme.example", "category_type": "Account", "action": "Update", "operation_detail": "Cloud recording: on"}]
    fake.on("api.zoom.us", "/v2/metrics/meetings", paged("meetings", meetings))
    fake.on("api.zoom.us", "/v2/report/operationlogs", paged("operation_logs", ops))
    fake.on("api.zoom.us", "/v2/report/activities", paged("activity_logs", []))
    first = _pull("zoom", {}, config=ZOOM_CONFIG, secrets=ZOOM)
    assert first.status == "success", first.error
    assert len(tokens) == 1
    assert sorted(i["external_id"] for i in first.items if i["item_type"] == "meetings") == sorted(m["uuid"] for m in meetings)
    assert len([i for i in first.items if i["item_type"] == "operation_logs"]) == 1
    tokens_seen = [r.q("next_page_token") for r in fake.requests if r.path == "/v2/metrics/meetings"]
    assert tokens_seen == ["", "2", "4"]
    first_from = next(r for r in fake.requests if r.path == "/v2/metrics/meetings").q("from")
    assert first_from < (now - timedelta(days=1)).strftime("%Y-%m-%d")  # the lookback
    fake.requests.clear()
    second = _pull("zoom", first.state, config=ZOOM_CONFIG, secrets=ZOOM)
    assert second.status == "success", second.error
    # From the last pull (an hour of overlap), not the lookback again.
    assert next(r for r in fake.requests if r.path == "/v2/metrics/meetings").q("from") >= (now - timedelta(days=1)).strftime("%Y-%m-%d")
    # Everything went to zoom.us and api.zoom.us only, under the connector's own credentials.
    assert {r.host for r in fake.requests} <= {"zoom.us", "api.zoom.us"}

    wrong = _pull("zoom", {}, config=ZOOM_CONFIG, secrets={"client_secret": "nope"})
    assert wrong.status == "error" and "Invalid client_id" in wrong.error and "nope" not in wrong.error
    assert "account ID, client ID and client secret" in ics._credentials_problem(ics.PROVIDERS["zoom"], {}, {})


def _google_key() -> tuple[dict[str, Any], Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"type": "service_account", "client_email": "hawk@acme.iam.gserviceaccount.com", "client_id": "109876543210", "private_key": pem, "private_key_id": "k1"}, key.public_key()


def test_google_meet_activity_is_read_with_the_workspace_service_account(fake: Fake) -> None:
    import jwt

    sa, public = _google_key()
    claims: list[dict[str, Any]] = []

    def token(r: Request) -> tuple[int, dict[str, str], Any]:
        form = {k: v[0] for k, v in parse_qs(r.body.decode()).items()}
        claims.append(jwt.decode(form["assertion"], public, algorithms=["RS256"], audience=ics.GOOGLE_TOKEN_URL))
        return 200, {}, {"access_token": "g-token", "expires_in": 3600}

    now = datetime.now(timezone.utc)
    meet = [{"id": {"time": _iso(now - timedelta(minutes=30)), "uniqueQualifier": "q1", "applicationName": "meet"}, "actor": {"email": "bot@otter.ai"}, "events": [{"name": "call_ended", "parameters": [{"name": "display_name", "value": "Otter.ai Notetaker"}]}]}]

    def report(r: Request) -> tuple[int, dict[str, str], Any]:
        return 200, {}, {"items": meet if r.path.endswith("/applications/meet") else []}

    fake.on("oauth2.googleapis.com", "/token", token)
    fake.on("admin.googleapis.com", "/admin/reports/v1/activity/users/all/applications/", report)
    fake.on("admin.googleapis.com", "/admin/directory/v1/", lambda r: (200, {}, {"users": []}))
    result = _pull("google_workspace", {}, config={"admin_email": "admin@acme.example"}, secrets={"service_account_json": json.dumps(sa)})
    assert result.status == "success", result.error
    assert [i["item_type"] for i in result.items if i["item_type"] == "meet_activity"] == ["meet_activity"]
    assert claims[0]["sub"] == "admin@acme.example" and "admin.reports.audit.readonly" in claims[0]["scope"]
    assert ics.modules_for_signal("google_workspace", "saas.google_workspace.meet_activity")


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_meeting_controls_use_the_tenants_connector_not_a_server_wide_token(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    import jwt

    from app.services.google_workspace_integration_service import execute_google_meet_notetaker_action
    from app.services.zoom_integration_service import execute_zoom_notetaker_action

    _zoom_token(fake)
    calls: list[Request] = []

    def control(r: Request) -> tuple[int, dict[str, str], Any]:
        calls.append(r)
        return 204, {}, b""

    fake.on("api.zoom.us", "/v2/meetings/", control)
    monkeypatch.setenv("HAWK_ZOOM_EXECUTION_ENABLED", "1")
    monkeypatch.setenv("HAWK_ZOOM_LOCK_MEETING_METHOD", "PATCH")
    monkeypatch.setenv("HAWK_ZOOM_LOCK_MEETING_PATH_TEMPLATE", "/meetings/{meeting_id}/status")
    monkeypatch.setenv("HAWK_ZOOM_ACCESS_TOKEN", "server-wide-token")  # no longer read
    no_connector = execute_zoom_notetaker_action(action="lock_meeting", payload={"meeting_id": "123"})
    assert no_connector["performed"] is False and no_connector["reason"] == "zoom_credentials_not_configured"
    done = execute_zoom_notetaker_action(action="lock_meeting", payload={"meeting_id": "123"}, connector=(ZOOM_CONFIG, ZOOM))
    assert done["performed"] is True, done
    assert calls[0].path == "/v2/meetings/123/status" and calls[0].headers["Authorization"] == "Bearer zoom-token"
    bad = execute_zoom_notetaker_action(action="lock_meeting", payload={"meeting_id": "123"}, connector=(ZOOM_CONFIG, {"client_secret": "x"}))
    assert bad["performed"] is False and "Invalid client_id" in bad["credential_problem"]

    sa, public = _google_key()
    claims: list[dict[str, Any]] = []

    def token(r: Request) -> tuple[int, dict[str, str], Any]:
        claims.append(jwt.decode({k: v[0] for k, v in parse_qs(r.body.decode()).items()}["assertion"], public, algorithms=["RS256"], audience=ics.GOOGLE_TOKEN_URL))
        return 200, {}, {"access_token": "cal-token", "expires_in": 3600}

    fake.on("oauth2.googleapis.com", "/token", token)
    def calendar(r: Request) -> tuple[int, dict[str, str], Any]:
        calls.append(r)
        if r.method == "GET":
            return 200, {}, {"id": "evt1", "organizer": {"email": "ceo@acme.example", "self": True}}
        return 204, {}, b""

    fake.on("www.googleapis.com", "/calendar/v3/", calendar)
    monkeypatch.setenv("HAWK_GOOGLE_MEET_EXECUTION_ENABLED", "1")
    monkeypatch.setenv("HAWK_GOOGLE_MEET_REMOVE_CALENDAR_NOTETAKER_INVITEE_METHOD", "PATCH")
    monkeypatch.setenv("HAWK_GOOGLE_MEET_REMOVE_CALENDAR_NOTETAKER_INVITEE_PATH_TEMPLATE", "/calendar/v3/calendars/primary/events/{meeting_id}")
    meet = execute_google_meet_notetaker_action(
        action="remove_calendar_notetaker_invitee",
        payload={"meeting_id": "evt1", "notetaker_email": "bot@otter.ai", "organizer_email": "ceo@acme.example"},
        connector=({"admin_email": "admin@acme.example"}, {"service_account_json": json.dumps(sa)}),
    )
    assert meet["performed"] is True, meet
    assert claims[0]["sub"] == "ceo@acme.example" and claims[0]["scope"] == "https://www.googleapis.com/auth/calendar"
    assert calls[-1].host == "www.googleapis.com" and calls[-1].headers["Authorization"] == "Bearer cal-token"
    assert [c.method for c in calls[-2:]] == ["GET", "PATCH"]
    # Another domain's user, or a user Google doesn't confirm as the organizer, gets no call.
    other = execute_google_meet_notetaker_action(
        action="remove_calendar_notetaker_invitee",
        payload={"meeting_id": "evt1", "notetaker_email": "bot@otter.ai", "organizer_email": "ceo@elsewhere.example"},
        connector=({"admin_email": "admin@acme.example"}, {"service_account_json": json.dumps(sa)}),
    )
    assert other["reason"] == "meeting_organizer_unknown"

    def not_organizer(r: Request) -> tuple[int, dict[str, str], Any]:
        calls.append(r)
        return 200, {}, {"id": "evt1", "organizer": {"email": "boss@acme.example"}}

    fake.on("www.googleapis.com", "/calendar/v3/", not_organizer)
    before = len(calls)
    refused = execute_google_meet_notetaker_action(
        action="remove_calendar_notetaker_invitee",
        payload={"meeting_id": "evt1", "notetaker_email": "bot@otter.ai", "organizer_email": "ceo@acme.example"},
        connector=({"admin_email": "admin@acme.example"}, {"service_account_json": json.dumps(sa)}),
    )
    assert refused["reason"] == "meeting_organizer_not_confirmed"
    assert [c.method for c in calls[before:]] == ["GET"]


def test_meeting_controls_refuse_dot_segments_and_an_unknown_organizer(monkeypatch: pytest.MonkeyPatch) -> None:
    """HK-00.03.74: a path value of "." or ".." could climb to another API path; and Hawk never acts in Google
    Workspace without an organizer to act as."""
    from app.services.google_workspace_integration_service import build_google_meet_notetaker_operation, execute_google_meet_notetaker_action
    from app.services.zoom_integration_service import build_zoom_notetaker_operation

    monkeypatch.setenv("HAWK_ZOOM_LOCK_MEETING_METHOD", "PATCH")
    monkeypatch.setenv("HAWK_ZOOM_LOCK_MEETING_PATH_TEMPLATE", "/meetings/{meeting_id}/status")
    assert build_zoom_notetaker_operation(action="lock_meeting", payload={"meeting_id": ".."})["reason"] == "zoom_path_template_invalid"
    assert build_zoom_notetaker_operation(action="lock_meeting", payload={"meeting_id": "123"})["path"] == "/meetings/123/status"

    monkeypatch.setenv("HAWK_GOOGLE_MEET_EXECUTION_ENABLED", "1")
    monkeypatch.setenv("HAWK_GOOGLE_MEET_REMOVE_MEETING_PARTICIPANT_METHOD", "PATCH")
    monkeypatch.setenv("HAWK_GOOGLE_MEET_REMOVE_MEETING_PARTICIPANT_PATH_TEMPLATE", "/calendar/v3/calendars/{calendar_id}/events/{meeting_id}")
    dotted = build_google_meet_notetaker_operation(action="remove_meeting_participant", payload={"meeting_id": "..", "calendar_id": "primary"})
    assert dotted.get("configured") is False
    no_organizer = execute_google_meet_notetaker_action(
        action="remove_meeting_participant", payload={"meeting_id": "evt-1"}, connector=({}, {"service_account_json": "{}"})
    )
    assert no_organizer["performed"] is False and no_organizer["reason"] == "meeting_organizer_unknown"
