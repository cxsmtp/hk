"""SIEM streaming (app/services/notifications/siem_stream.py, app/api/routers/notifications.py): CEF escaping, RFC 5424
messages in RFC 5425 framing, the TLS context (CA pinning, client certificate, fingerprint), the Splunk HEC envelope,
the Sentinel Logs Ingestion request, redaction and pseudonyms, the cursor (resume without loss or duplicates, a failed
batch sent again), tenant isolation, the outbound policy, permissions and the audit log. Synthetic data only."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.audit import AuditLog
from app.db.models.notifications import SiemStream
from app.db.models.user import UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services.audit_service import write_audit_log
from app.services.notifications import events, outbound, siem_stream

PUBLIC = "93.184.216.34"
EMAIL = "omar.rahman@example.test"
CARD = "4111 1111 1111 1111"
HEC_TOKEN = "0f1e2d3c-hec-token-SECRET"
DIRECTORY = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(outbound, "_resolver", lambda host, port: [PUBLIC])
    monkeypatch.setattr(outbound, "_sleep", lambda seconds: None)
    siem_stream._TOKENS.clear()


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'siem.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield client, session_local
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _register(client: TestClient, email: str) -> dict[str, str]:
    answer = client.post("/auth/register", json={"email": email, "password": "Password123!", "full_name": "Owner"})
    assert answer.status_code == 200, answer.text
    body = answer.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


class FakeResponse:
    def __init__(self, status: int, body: object = None) -> None:
        self.status_code = status
        self._body = body
        self.text = json.dumps(body) if body is not None else ""

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeHttp:
    """Records every request; answers from a list (the last answer repeats)."""

    def __init__(self, answers: list[FakeResponse]) -> None:
        self.answers = answers
        self.calls: list[dict] = []
        self.factories: list[tuple] = []

    def __call__(self, kind, url, extra):
        self.factories.append((kind, url, tuple(extra)))
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def _stream(kind: str, config: dict, secrets: dict, tenant_id: str = "tenant-a") -> SiemStream:
    return SiemStream(id="stream-1", tenant_id=tenant_id, kind=kind, name=kind, enabled=True, config=config, encrypted_secrets=outbound.seal(secrets), cursor_seq=0, sent_count=0, consecutive_failures=0, status="new")


def _audit(db, tenant_id: str, action: str = "telemetry.browser.interaction_eval", **payload):
    return write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=None,
        actor_type="human",
        action=action,
        resource_type="tenant",
        resource_id=tenant_id,
        payload={"decision": "block", "domain": "chatgpt.com", "prompt": f"mail {EMAIL} card {CARD}", **payload},
    )


# ---- Formats --------------------------------------------------------------------------------------------------------


def test_cef_escaping() -> None:
    assert siem_stream.cef_header_escape("a|b\\c\nd") == "a\\|b\\\\c d"
    assert siem_stream.cef_value_escape("x=1\\2\r\nnext\nline") == "x\\=1\\\\2\\nnext\\nline"
    line = siem_stream.cef_line(
        {"activity_name": "gateway.llm|intercept", "severity": "High", "time": "2026-12-11T10:00:00Z", "event_uid": "e-1", "decision": "block", "actor_uid": "hawk-pseudo:abc", "tenant_uid": "t=1", "sequence": 7, "status": "unknown"},
        version="HK-00.03.42",
    )
    assert line.startswith("CEF:0|Hawk|Hawk AI|HK-00.03.42|gateway.llm\\|intercept|gateway llm\\|intercept|8|")
    extension = line.split("|", 7)[7]
    assert "rt=1796983200000" in extension and "externalId=e-1" in extension and "act=block" in extension
    assert "cs1=t\\=1" in extension and "cn1=7" in extension and "outcome=" not in extension


def test_rfc5424_message_and_rfc5425_framing() -> None:
    event = {"activity_name": "backup.failed", "severity": "Critical", "time": "2026-12-11T10:00:00Z", "event_uid": "e-2"}
    message = siem_stream.syslog_message(event, fmt="json", hostname="hawk-1", facility=16)
    text = message.decode("utf-8")
    assert text.startswith("<130>1 2026-12-11T10:00:00Z hawk-1 hawk-ai - backup.failed - {")
    assert json.loads(text.split(" - ", 2)[2])["event_uid"] == "e-2"
    framed = siem_stream.frame(message)
    length, _, rest = framed.partition(b" ")
    assert int(length) == len(rest) == len(message) and rest == message
    cef = siem_stream.syslog_message({**event, "severity": "Low"}, fmt="cef", hostname="bad host name", facility=1).decode()
    assert cef.startswith("<14>1 2026-12-11T10:00:00Z badhostname hawk-ai - backup.failed - CEF:0|Hawk|Hawk AI|")


def test_hec_envelope_and_request() -> None:
    stream = _stream("splunk_hec", {"url": "https://splunk.example.com:8088", "index": "security", "sourcetype": "hawk:audit"}, {"token": HEC_TOKEN})
    rows = [{"time": "2026-12-11T10:00:00Z", "event_uid": "e-1", "activity_name": "backup.failed"}, {"time": "2026-12-11T10:00:01Z", "event_uid": "e-2"}]
    http = FakeHttp([FakeResponse(200, {"text": "Success", "code": 0})])
    siem_stream.send_hec(stream, rows, http=http)
    call = http.calls[0]
    assert call["url"] == "https://splunk.example.com:8088/services/collector/event"
    assert call["headers"]["Authorization"] == f"Splunk {HEC_TOKEN}" and call["headers"]["X-Splunk-Request-Channel"] == "stream-1"
    lines = [json.loads(line) for line in call["content"].decode().split("\n")]
    assert lines[0] == {"time": 1796983200.0, "host": "hawk-ai", "source": "hawk-ai", "sourcetype": "hawk:audit", "index": "security", "event": rows[0]}
    assert lines[1]["event"]["event_uid"] == "e-2"
    assert siem_stream.hec_url("https://x.splunkcloud.com/services/collector") == "https://x.splunkcloud.com/services/collector/event"
    with pytest.raises(siem_stream.StreamSendError, match="Invalid token"):
        siem_stream.send_hec(stream, rows, http=FakeHttp([FakeResponse(403, {"text": "Invalid token", "code": 4})]))


def test_sentinel_logs_ingestion_request() -> None:
    config = {"directory_id": DIRECTORY, "client_id": CLIENT, "dce_url": "https://hawk-dce-abcd.westeurope-1.ingest.monitor.azure.com", "dcr_id": "dcr-0123456789abcdef0123456789abcdef", "stream_name": "Custom-HawkAI_CL"}
    stream = _stream("sentinel", config, {"client_secret": "entra-SECRET"})
    http = FakeHttp([FakeResponse(200, {"access_token": "eyJ.token", "expires_in": 3600}), FakeResponse(204)])
    rows = [{"EventId": "e-1", "TimeGenerated": "2026-12-11T10:00:00Z", "Sequence": 4}]
    siem_stream.send_sentinel(stream, rows, http=http)
    token, ingest = http.calls
    assert token["url"] == f"https://login.microsoftonline.com/{DIRECTORY}/oauth2/v2.0/token"
    assert token["data"] == {"grant_type": "client_credentials", "client_id": CLIENT, "client_secret": "entra-SECRET", "scope": "https://monitor.azure.com//.default"}
    assert ingest["url"] == "https://hawk-dce-abcd.westeurope-1.ingest.monitor.azure.com/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-HawkAI_CL?api-version=2023-01-01"
    assert ingest["headers"]["Authorization"] == "Bearer eyJ.token" and json.loads(ingest["content"]) == rows
    assert http.factories[0] == ("sentinel", ingest["url"], (token["url"],))
    # The token is kept until it expires.
    again = FakeHttp([FakeResponse(204)])
    siem_stream.send_sentinel(stream, rows, http=again)
    assert len(again.calls) == 1
    with pytest.raises(siem_stream.StreamSendError, match="Monitoring Metrics Publisher"):
        siem_stream.send_sentinel(stream, rows, http=FakeHttp([FakeResponse(403, {"error": {"code": "OperationFailed"}})]))


def test_syslog_sends_framed_messages_over_tls_and_checks_a_pinned_fingerprint() -> None:
    received = []

    class Conn:
        def __init__(self, cert: bytes) -> None:
            self.cert = cert

        def getpeercert(self, binary_form=False):
            return self.cert

        def sendall(self, data):
            received.append(data)

        def close(self):
            pass

    stream = _stream("syslog", {"host": "siem.example.com", "port": 6514, "format": "cef", "facility": 16, "hostname": "hawk-1"}, {})
    seen = []
    rows = [{"activity_name": "a.b", "severity": "High", "time": "2026-12-11T10:00:00Z", "event_uid": "e-1"}, {"activity_name": "c.d", "severity": "Low", "time": "2026-12-11T10:00:01Z", "event_uid": "e-2"}]
    siem_stream.send_syslog(stream, rows, connect=lambda address, port, name, context: (seen.append((address, port, name, context.minimum_version)) or Conn(b"cert")))
    assert seen[0][:3] == (PUBLIC, 6514, "siem.example.com") and seen[0][3] >= __import__("ssl").TLSVersion.TLSv1_2
    data = received[0]
    first_len, _, rest = data.partition(b" ")
    first = rest[: int(first_len)]
    assert first.startswith(b"<132>1 2026-12-11T10:00:00Z hawk-1 hawk-ai - a.b - CEF:0|")
    second_len, _, second = rest[int(first_len):].partition(b" ")
    assert len(second) == int(second_len) and b"externalId=e-2" in second
    stream.config = {**stream.config, "server_fingerprint": hashlib.sha256(b"other").hexdigest()}
    with pytest.raises(siem_stream.StreamSendError, match="pinned"):
        siem_stream.send_syslog(stream, rows, connect=lambda *a: Conn(b"cert"))
    stream.config = {**stream.config, "server_fingerprint": hashlib.sha256(b"cert").hexdigest()}
    siem_stream.send_syslog(stream, rows, connect=lambda *a: Conn(b"cert"))


def _pem_pair(common_name: str, issuer=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer_name, issuer_key = (issuer[0], issuer[1]) if issuer else (name, key)
    now = dt.datetime.now(dt.timezone.utc)
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
    if issuer is None:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    cert = builder.sign(issuer_key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return cert_pem, key_pem, name, key


def test_tls_context_pins_the_ca_and_loads_a_client_certificate() -> None:
    import ssl

    ca_pem, _, ca_name, ca_key = _pem_pair("Hawk Test CA")
    client_pem, client_key, _, _ = _pem_pair("hawk-client", issuer=(ca_name, ca_key))
    context = siem_stream.tls_context({"ca_pem": ca_pem, "client_cert_pem": client_pem}, {"client_key_pem": client_key})
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    # Only the CA given is trusted.
    assert [c["subject"] for c in context.get_ca_certs()] == [((("commonName", "Hawk Test CA"),),)]
    with pytest.raises(siem_stream.StreamConfigError, match="CA certificate"):
        siem_stream.tls_context({"ca_pem": "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"}, {})
    with pytest.raises(siem_stream.StreamConfigError, match="both"):
        siem_stream.tls_context({"client_cert_pem": client_pem}, {})
    other_pem, other_key, _, _ = _pem_pair("someone-else")
    with pytest.raises(siem_stream.StreamConfigError, match="belong together"):
        siem_stream.tls_context({"client_cert_pem": client_pem}, {"client_key_pem": other_key})


def test_syslog_collector_on_a_private_network_needs_the_allowlist(monkeypatch) -> None:
    monkeypatch.setattr(outbound, "_resolver", lambda host, port: ["10.1.2.3"])
    with pytest.raises(outbound.DestinationError, match="siem"):
        outbound.check_socket_target("syslog", "collector.corp.example", 6514, raw_allowlist="{}")
    assert outbound.check_socket_target("syslog", "collector.corp.example", 6514, raw_allowlist=json.dumps({"siem": ["https://collector.corp.example:6514"]})) == "10.1.2.3"
    with pytest.raises(outbound.DestinationError):
        outbound.check_socket_target("syslog", "collector.corp.example", 514, raw_allowlist=json.dumps({"siem": ["https://collector.corp.example:6514"]}))
    monkeypatch.setattr(outbound, "_resolver", lambda host, port: ["127.0.0.1"])
    with pytest.raises(outbound.DestinationError):
        outbound.check_socket_target("syslog", "localhost", 6514, raw_allowlist=json.dumps({"siem": ["https://localhost:6514"]}))
    with pytest.raises(outbound.DestinationError):
        outbound.check_socket_target("syslog", "169.254.169.254", 6514, raw_allowlist="{}")


# ---- Streaming from the cursor --------------------------------------------------------------------------------------


def _db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'stream.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _tenant(db, tenant_id: str) -> None:
    from app.db.models.tenant import Tenant

    db.add(Tenant(id=tenant_id, name=tenant_id, slug=tenant_id))
    db.flush()


def _sent_events(http: FakeHttp) -> list[dict]:
    out = []
    for call in http.calls:
        out.extend(json.loads(line)["event"] for line in call["content"].decode().split("\n"))
    return out


def test_the_cursor_resumes_without_loss_or_duplicates_and_a_failed_batch_is_sent_again(tmp_path) -> None:
    engine, session_local = _db(tmp_path)
    with session_local() as db:
        _tenant(db, "tenant-a")
        _tenant(db, "tenant-b")
        _audit(db, "tenant-a")
        _audit(db, "tenant-b")
        _audit(db, "tenant-a", action="backup.failed")
        _audit(db, "tenant-a", action="settings.smtp")
        stream = siem_stream.create_stream(db, tenant_id="tenant-a", body={"kind": "splunk_hec", "startFrom": "all", "config": {"url": "https://splunk.example.com:8088", "token": HEC_TOKEN}}, by="owner@example.com")
        db.commit()
        stream_id = stream.id
        assert siem_stream.stream_view(db, stream)["backlog"] == 3

    # The SIEM is down: nothing moves, the stream waits before trying again.
    at = events.now()
    with session_local() as db:
        stream = db.get(SiemStream, stream_id)
        down = FakeHttp([FakeResponse(503, {"text": "Server is busy", "code": 9})])
        result = siem_stream.stream_once(db, stream, at=at, http=down)
        db.commit()
        assert result["sent"] == 0 and "503" in result["error"]
        assert stream.cursor_seq == 0 and stream.status == "failing" and events.aware(stream.next_attempt_at) == at + dt.timedelta(seconds=30)
        assert siem_stream.stream_once(db, stream, at=at + dt.timedelta(seconds=5), http=down)["skipped"] == "waiting"

    # Back up: the same three are sent (at-least-once), then the cursor moves.
    with session_local() as db:
        stream = db.get(SiemStream, stream_id)
        up = FakeHttp([FakeResponse(200, {"text": "Success", "code": 0})])
        assert siem_stream.stream_once(db, stream, at=at + dt.timedelta(seconds=31), http=up)["sent"] == 3
        db.commit()
        sent = _sent_events(up)
        assert [e["sequence"] for e in sent] == [1, 2, 3]
        assert {e["tenant_uid"] for e in sent} == {"tenant-a"}
        assert [e["activity_name"] for e in sent] == ["telemetry.browser.interaction_eval", "backup.failed", "settings.smtp"]
        assert sent[0]["alert_type"] == "prompt.blocked" and sent[1]["alert_type"] == "backup.failed" and sent[0]["decision"] == "block"
        text = json.dumps(sent)
        assert EMAIL not in text and CARD not in text and "4111111111111111" not in text
        ids = [e["event_uid"] for e in sent]
        assert len(set(ids)) == 3

    # A restart (a new session, a new process): nothing already accepted is sent again.
    with session_local() as db:
        stream = db.get(SiemStream, stream_id)
        assert stream.cursor_seq == 3 and stream.status == "ok" and stream.sent_count == 3 and stream.last_error == ""
        idle = FakeHttp([FakeResponse(200, {"text": "Success", "code": 0})])
        assert siem_stream.stream_once(db, stream, http=idle)["sent"] == 0 and idle.calls == []
        _audit(db, "tenant-a", action="updates.failed")
        _audit(db, "tenant-b", action="updates.failed")
        db.commit()
        more = FakeHttp([FakeResponse(200, {"text": "Success", "code": 0})])
        assert siem_stream.run(db, http=more)["sent"] == 1
        assert [e["sequence"] for e in _sent_events(more)] == [4]
        assert siem_stream.stream_view(db, db.get(SiemStream, stream_id))["backlog"] == 0
    engine.dispose()


def test_a_new_stream_starts_from_now_unless_asked_for_everything(tmp_path) -> None:
    engine, session_local = _db(tmp_path)
    with session_local() as db:
        _tenant(db, "tenant-a")
        _audit(db, "tenant-a")
        _audit(db, "tenant-a")
        stream = siem_stream.create_stream(db, tenant_id="tenant-a", body={"kind": "splunk_hec", "config": {"url": "https://splunk.example.com", "token": HEC_TOKEN}}, by="x")
        assert stream.cursor_seq == 2
        http = FakeHttp([FakeResponse(200, {"code": 0})])
        assert siem_stream.stream_once(db, stream, http=http)["sent"] == 0
    engine.dispose()


def test_sentinel_rows_from_audit_entries_are_pseudonymised(tmp_path) -> None:
    engine, session_local = _db(tmp_path)
    with session_local() as db:
        _tenant(db, "tenant-a")
        from app.db.models.user import User

        db.add(User(id="user-1", email=EMAIL, full_name="Omar", hashed_password="x"))
        db.flush()
        write_audit_log(db, tenant_id="tenant-a", actor_user_id="user-1", actor_type="human", action="gateway.llm.intercept", resource_type="ai_system", resource_id="ai-1", payload={"final_decision": "deny", "prompt": CARD})
        rows = db.scalars(select(AuditLog)).all()
        projected = siem_stream.project("tenant-a", rows, adapter="sentinel")
        row = projected[0]
        assert row["EventType"] == "gateway.llm.intercept" and row["Decision"] == "deny" and row["Sequence"] == 1 and row["AlertType"] == "prompt.blocked"
        assert row["AiSystemId"] == "ai-1" and row["ActorId"].startswith("hawk-pseudo:") and row["Severity"] == "High"
        assert "user-1" not in json.dumps(row) and CARD not in json.dumps(row)
    engine.dispose()


# ---- The console API ------------------------------------------------------------------------------------------------


def test_streams_api_keeps_secrets_audits_and_is_owner_and_tenant_scoped(env, monkeypatch) -> None:
    client, session_local = env
    owner = _register(client, "siem-owner@example.com")
    other = _register(client, "siem-other@example.com")
    created = client.post("/settings/siem/streams", headers=owner, json={"kind": "splunk_hec", "name": "Splunk", "config": {"url": "https://splunk.example.com:8088", "index": "security", "token": HEC_TOKEN}})
    assert created.status_code == 201, created.text
    stream = created.json()["stream"]
    # The stream starts from now: its own "created" entry is the first it sends.
    assert stream["config"]["hasToken"] is True and "token" not in stream["config"] and stream["backlog"] == 1
    assert HEC_TOKEN not in json.dumps(client.get("/settings/siem", headers=owner).json())
    assert client.post("/settings/siem/streams", headers=owner, json={"kind": "sentinel", "config": {"directory_id": "nope"}}).status_code == 400
    assert client.post("/settings/siem/streams", headers=owner, json={"kind": "splunk_hec", "config": {"url": "http://splunk.example.com", "token": "t"}}).status_code == 400
    with session_local() as db:
        assert HEC_TOKEN not in (db.get(SiemStream, stream["id"]).encrypted_secrets or "")

    # A config change keeps a token left empty.
    changed = client.patch(f"/settings/siem/streams/{stream['id']}", headers=owner, json={"config": {"index": "hawk"}})
    assert changed.status_code == 200 and changed.json()["stream"]["config"]["index"] == "hawk" and changed.json()["stream"]["config"]["hasToken"]

    sent = []
    monkeypatch.setattr(siem_stream, "send_hec", lambda row, rows, http=None: sent.append(rows))
    tested = client.post(f"/settings/siem/streams/{stream['id']}/test", headers=owner)
    assert tested.status_code == 200 and sent[0][0]["activity_name"] == "hawk.siem.test" and sent[0][0]["sequence"] == 0

    def refuse(row, rows, http=None):
        raise siem_stream.StreamSendError("Splunk answered 403: Invalid token.")

    monkeypatch.setattr(siem_stream, "send_hec", refuse)
    assert client.post(f"/settings/siem/streams/{stream['id']}/test", headers=owner).status_code == 400

    assert client.get("/settings/siem", headers=other).json()["streams"] == []
    for method in ("patch", "delete"):
        assert getattr(client, method)(f"/settings/siem/streams/{stream['id']}", headers=other, **({"json": {"name": "x"}} if method == "patch" else {})).status_code == 404
    assert client.post(f"/settings/siem/streams/{stream['id']}/test", headers=other).status_code == 404

    viewer = _register(client, "siem-viewer@example.com")
    with session_local() as db:
        row = db.execute(select(UserTenantRole).where(UserTenantRole.tenant_id == viewer["X-Tenant-ID"])).scalars().first()
        row.role = "auditor"
        db.commit()
    assert client.get("/settings/siem", headers=viewer).status_code == 403

    assert client.delete(f"/settings/siem/streams/{stream['id']}", headers=owner).status_code == 200
    with session_local() as db:
        actions = [a.action for a in db.scalars(select(AuditLog).where(AuditLog.resource_type == "siem_stream").order_by(AuditLog.seq))]
        payloads = json.dumps([a.payload for a in db.scalars(select(AuditLog).where(AuditLog.resource_type == "siem_stream"))])
    assert actions == ["settings.siem.stream.created", "settings.siem.stream.updated", "settings.siem.stream.tested", "settings.siem.stream.tested", "settings.siem.stream.deleted"]
    assert HEC_TOKEN not in payloads


def test_stream_settings_are_checked() -> None:
    with pytest.raises(siem_stream.StreamConfigError, match="GUID"):
        siem_stream.clean_config("sentinel", {"directory_id": "x", "client_id": CLIENT, "dce_url": "https://a.ingest.monitor.azure.com", "dcr_id": "dcr-0123456789abcdef0123456789abcdef", "client_secret": "s"})
    with pytest.raises(siem_stream.StreamConfigError, match="ingestion endpoint"):
        siem_stream.clean_config("sentinel", {"directory_id": DIRECTORY, "client_id": CLIENT, "dce_url": "https://evil.example.com", "dcr_id": "dcr-0123456789abcdef0123456789abcdef", "client_secret": "s"})
    config, secrets = siem_stream.clean_config("sentinel", {"directory_id": DIRECTORY, "client_id": CLIENT, "dce_url": "https://a.ingest.monitor.azure.com/", "dcr_id": "dcr-0123456789abcdef0123456789abcdef", "client_secret": "s"})
    assert config["dce_url"] == "https://a.ingest.monitor.azure.com" and config["stream_name"] == "Custom-HawkAI_CL" and secrets == {"client_secret": "s"}
    with pytest.raises(siem_stream.StreamConfigError, match="CEF or JSON"):
        siem_stream.clean_config("syslog", {"host": "siem.example.com", "format": "leef"})
    config, _ = siem_stream.clean_config("syslog", {"host": "siem.example.com", "format": "json"})
    assert config["port"] == 6514 and config["facility"] == 16
