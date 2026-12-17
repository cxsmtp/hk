from __future__ import annotations

import ssl
import sys
import types

import pytest

from app.services.external_risk_intel import transport_security as ts


class _DummySSLContext:
    def __init__(self) -> None:
        self.check_hostname = False
        self.verify_mode = ssl.CERT_NONE
        self.options = 0
        self.verify_flags = ssl.VERIFY_DEFAULT
        self.minimum_version = ssl.TLSVersion.TLSv1_2
        self.loaded_cert_chain: tuple[str, str] | None = None

    def load_cert_chain(self, *, certfile: str, keyfile: str) -> None:
        self.loaded_cert_chain = (certfile, keyfile)


def test_build_ssl_context_uses_explicit_ca_bundle_path(monkeypatch, tmp_path) -> None:
    ca_path = tmp_path / "ca-bundle.pem"
    ca_path.write_text("dummy-ca")
    captured: list[str | None] = []

    def _fake_create_default_context(*, purpose: ssl.Purpose, cafile: str | None = None) -> _DummySSLContext:
        assert purpose == ssl.Purpose.SERVER_AUTH
        captured.append(cafile)
        return _DummySSLContext()

    monkeypatch.setattr(ts.ssl, "create_default_context", _fake_create_default_context)
    monkeypatch.setattr(ts.settings, "external_risk_tls_dir", str(tmp_path))
    ctx = ts.build_ssl_context(
        transport_policy={"minimum_tls_version": "TLSv1.3", "ca_bundle_path": str(ca_path)},
        auth_config={},
    )
    assert isinstance(ctx, _DummySSLContext)
    assert captured == [str(ca_path.resolve())]
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3


def test_build_ssl_context_rejects_invalid_explicit_ca_bundle_path(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(ts.settings, "external_risk_tls_dir", str(tmp_path))
    with pytest.raises(ValueError, match="invalid_ca_bundle_path"):
        ts.build_ssl_context(
            transport_policy={"ca_bundle_path": str(tmp_path / "missing-ca.pem")},
            auth_config={},
        )


def _fail_context(*, purpose: ssl.Purpose, cafile: str | None = None) -> _DummySSLContext:  # noqa: ARG001
    raise AssertionError("no SSL context may be built from a refused path")


@pytest.mark.parametrize("configured", [False, True])
@pytest.mark.parametrize("field", ["ca_bundle_path", "mtls_client_cert_path", "mtls_client_key_path"])
def test_build_ssl_context_refuses_tenant_paths_outside_the_tls_dir(monkeypatch, tmp_path, configured, field) -> None:
    # A workspace administrator writes the transport policy and auth config; the server must not open (or reveal the
    # existence of) its own files on their say-so: secrets, its TLS key, another folder reached with "../".
    allowed = tmp_path / "tls"
    allowed.mkdir()
    outside = tmp_path / "server-secret.pem"
    outside.write_text("not for tenants")
    (allowed / "client.pem").write_text("cert")
    (allowed / "link.pem").symlink_to(outside)
    monkeypatch.setattr(ts.settings, "external_risk_tls_dir", str(allowed) if configured else "")
    monkeypatch.setattr(ts.ssl, "create_default_context", _fail_context if field == "ca_bundle_path" else (lambda **_kw: _DummySSLContext()))
    for value in (str(outside), "../server-secret.pem", str(allowed / "link.pem"), "/etc/passwd"):
        auth = {"mtls_client_cert_path": str(allowed / "client.pem"), "mtls_client_key_path": str(allowed / "client.pem")}
        policy: dict = {}
        if field == "ca_bundle_path":
            policy[field] = value
        else:
            auth[field] = value
        # Unconfigured, every such path is refused (the certificate is checked before its key).
        with pytest.raises(ValueError, match=f"{field}_not_allowed" if configured else "_path_not_allowed"):
            ts.build_ssl_context(transport_policy=policy, auth_config=auth)


def test_build_ssl_context_loads_client_certificate_inside_the_tls_dir(monkeypatch, tmp_path) -> None:
    (tmp_path / "client.pem").write_text("cert")
    (tmp_path / "client.key").write_text("key")
    monkeypatch.setattr(ts.settings, "external_risk_tls_dir", str(tmp_path))
    monkeypatch.setattr(ts.ssl, "create_default_context", lambda **_kw: _DummySSLContext())
    ctx = ts.build_ssl_context(
        transport_policy={},
        auth_config={"mtls_client_cert_path": "client.pem", "mtls_client_key_path": str(tmp_path / "client.key")},
    )
    assert ctx.loaded_cert_chain == (str((tmp_path / "client.pem").resolve()), str((tmp_path / "client.key").resolve()))


def test_build_ssl_context_falls_back_to_certifi_bundle(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    ca_path = tmp_path / "certifi-ca.pem"
    ca_path.write_text("dummy-ca")
    captured: list[str | None] = []

    def _fake_create_default_context(*, purpose: ssl.Purpose, cafile: str | None = None) -> _DummySSLContext:
        assert purpose == ssl.Purpose.SERVER_AUTH
        captured.append(cafile)
        return _DummySSLContext()

    fake_certifi = types.SimpleNamespace(where=lambda: str(ca_path))
    monkeypatch.setitem(sys.modules, "certifi", fake_certifi)
    monkeypatch.setattr(ts.ssl, "create_default_context", _fake_create_default_context)

    ts.build_ssl_context(
        transport_policy={},
        auth_config={},
    )
    assert captured == [str(ca_path)]


def test_build_ssl_context_uses_system_trust_store_when_requested(monkeypatch) -> None:
    fake_ctx = _DummySSLContext()
    fake_truststore = types.SimpleNamespace(SSLContext=lambda _protocol: fake_ctx)
    monkeypatch.setitem(sys.modules, "truststore", fake_truststore)

    def _fail_if_called(*, purpose: ssl.Purpose, cafile: str | None = None) -> _DummySSLContext:  # noqa: ARG001
        raise AssertionError("ssl.create_default_context should not be used when truststore is available")

    monkeypatch.setattr(ts.ssl, "create_default_context", _fail_if_called)
    ctx = ts.build_ssl_context(
        transport_policy={},
        auth_config={},
        use_system_trust_store=True,
    )
    assert ctx is fake_ctx
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_build_ssl_context_system_mode_falls_back_to_python_default(monkeypatch) -> None:
    fake_truststore = types.SimpleNamespace(SSLContext=lambda _protocol: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setitem(sys.modules, "truststore", fake_truststore)
    captured: list[str | None] = []

    def _fake_create_default_context(*, purpose: ssl.Purpose, cafile: str | None = None) -> _DummySSLContext:
        assert purpose == ssl.Purpose.SERVER_AUTH
        captured.append(cafile)
        return _DummySSLContext()

    monkeypatch.setattr(ts.ssl, "create_default_context", _fake_create_default_context)
    ts.build_ssl_context(
        transport_policy={},
        auth_config={},
        use_system_trust_store=True,
    )
    assert captured == [None]
