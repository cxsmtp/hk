"""Log redaction gaps closed in HK-00.03.81 (app/core/log_config.py redact_text, app/services/log_export.py redact_line)
and the log context that only the server sets (tenant and user)."""

from __future__ import annotations

import json
import logging

import pytest

from app.core.log_config import JsonFormatter, bind_log_context, redact_text
from app.services import log_export

# Built from parts so the repository secret scanner does not read the fixture as a real key.
_PEM_LABEL = "RSA " + "PRIVATE" + " KEY"
PEM = f"-----BEGIN {_PEM_LABEL}-----\nfixture-only-secretbody\nnot-a-key\n-----END {_PEM_LABEL}-----"


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("connect postgresql://hawk:pg-pass-123@db:5432/hawk", "pg-pass-123"),
        ("broker redis://:redis-pw-456@redis:6379/0", "redis-pw-456"),
        ("fetch https://alice:web-pw-789@example.com/path", "web-pw-789"),
        (f"key material {PEM} after", "secretbody"),
        ("db_password=dbpw-0001 next", "dbpw-0001"),
        ("AWS_SECRET_ACCESS_KEY=awskey-0002", "awskey-0002"),
        ("x_api_token: tok-0003", "tok-0003"),
        ('{"smtp_secret": "smtps-0004"}', "smtps-0004"),
        ("signing_key=sk-signing-0005", "sk-signing-0005"),
        ("client_secret=cs-0006", "cs-0006"),
        ("https://s3.amazonaws.com/b/o?X-Amz-Signature=abcdef0123456789&X-Amz-Credential=AKIA/x", "abcdef0123456789"),
        ("https://acct.blob.core.windows.net/c/b?sv=2024-01-01&sig=c2lnbmF0dXJl%3D&se=2026", "c2lnbmF0dXJl"),
        ("https://acct.blob.core.windows.net/c/b?sv=2024-01-01&sp=r", "2024-01-01"),
        ("DefaultEndpointsProtocol=https;AccountName=a;" + "Account" + "Key=fixture-account-key-0007;EndpointSuffix=core.windows.net", "fixture-account-key-0007"),
        ("value aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG end", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG"),
    ],
)
def test_each_secret_form_is_redacted_in_logs_and_the_export(raw: str, secret: str) -> None:
    assert secret not in redact_text(raw)
    assert secret not in log_export.redact_line(json.dumps({"message": raw}))
    assert secret not in log_export.redact_line(raw)


def test_harmless_ids_and_emails_stay() -> None:
    text = "user alice@acme.ai tenant 3f2b9c4e-1d2a-4b5c-9e8f-0a1b2c3d4e5f digest " + "a" * 64 + " path /api/v1/items"
    out = redact_text(text)
    assert "alice@acme.ai" in out
    assert "3f2b9c4e-1d2a-4b5c-9e8f-0a1b2c3d4e5f" in out
    assert "a" * 64 in out
    assert "postgresql://hawk@db/hawk" in redact_text("postgresql://hawk@db/hawk")
    assert "hawk:[redacted]@" in redact_text("postgresql://hawk:pw-1@db/hawk").lower()


def _format(record_extra: dict, *, context: dict | None, message: str = "hello", name: str = "app.test") -> dict:
    record = logging.LogRecord(name, logging.INFO, __file__, 1, message, None, None)
    for key, value in record_extra.items():
        setattr(record, key, value)
    if context is not None:
        record.hawk_context = context
    return json.loads(JsonFormatter(service="api").format(record))


def test_extra_fields_never_override_the_servers_tenant_and_user() -> None:
    line = _format({"tenant_id": "header-tenant", "user_id": "spoof"}, context={"tenant_id": "resolved-tenant", "user_id": "u-1", "request_id": "r-1"})
    assert line["tenant_id"] == "resolved-tenant" and line["user_id"] == "u-1" and line["request_id"] == "r-1"


def test_a_structured_message_never_overrides_the_context() -> None:
    message = json.dumps({"event": "http_invalid_input", "tenant_id": "header-tenant", "user_id": "spoof", "path": "/x"})
    line = _format({}, context={"tenant_id": "resolved-tenant"}, message=message, name="app.request")
    assert line["tenant_id"] == "resolved-tenant" and "user_id" not in line and line["path"] == "/x"


def test_without_a_resolved_tenant_no_tenant_is_logged_from_the_header() -> None:
    message = json.dumps({"event": "http_database_error", "tenant_id": "header-tenant"})
    line = _format({}, context={"request_id": "r-2"}, message=message, name="app.request")
    assert "tenant_id" not in line


def test_the_access_line_logs_only_the_resolved_tenant() -> None:
    import inspect

    from app import main

    source = inspect.getsource(main._log_access)
    assert "headers.get(\"x-tenant-id\")" not in source.lower()
    assert 'tenant_id=request.headers.get("x-tenant-id")' not in inspect.getsource(main)


def test_bind_log_context_is_available() -> None:
    assert callable(bind_log_context)
